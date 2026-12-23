# M08 portability report

"Tested" means executed on that system during M08; the raw output is in `docs/crypto/data/m08/`. "By design only" means code that exists but was not executed.

## 1. Platforms

| Platform | Status | What was executed |
| :--- | :--- | :--- |
| Windows 11 (10.0.26200) x64, NTFS, .NET 10.0.12 | **Tested** | Default test suite, acceptance with real processes, mutation tests, benchmarks |
| Ubuntu 22.04 x64 in WSL2, ext4, glibc 2.35, .NET 10.0.12, OpenSSL 3.0.2 | **Tested** | Default test suite, acceptance with real processes, Unix mutation tests |
| Linux process on a Windows drive (`/mnt/c`, 9p, no Unix permissions) | **Tested**, main commands | `filesystem_linux_9p.txt` |
| Windows process on a WSL share (`\\wsl.localhost`, no Windows ACLs) | **Tested**, main commands | `filesystem_windows_wslshare.txt` |
| macOS (any) | **Not tested**: no machine available | `renamex_np` publication and Unix modes by design only |
| Linux outside WSL2, musl (Alpine), ARM64 | **Not tested** | |
| FAT32, exFAT, SMB, NFS | **Not tested** | The two 9p cases above are the only file systems without access control that were executed |

Containers are portable: 52 containers written on Windows were decrypted on Linux and 52 in the other direction, all with the original SHA-256 (`cross_platform.txt`).

## 2. Publication without overwriting

The output is written to a new `.dcl-<random>.tmp` in the destination directory, flushed, and then published:

| System | Operation | Existing destination |
| :--- | :--- | :--- |
| Windows | `File.Move(overwrite: false)` (`MoveFileEx` without the replace flag) | fails, exit 5 |
| Linux | `renameat2(RENAME_NOREPLACE)` | fails, exit 5 |
| macOS (not executed) | `renamex_np(RENAME_EXCL)` | expected to fail, exit 5 |
| Unix without support for these | `link` then `unlink` of the temporary name | `link` fails, exit 5 |
| Neither available | | error, exit 5; nothing is published |

Why not `File.Move` everywhere: on Unix, .NET checks for the destination and then renames in two steps, so a file created in between could be replaced (from knowledge of the runtime; the M07 finding F9 is the same point). Four concurrent publishers over 200 rounds had exactly one winner each time, on NTFS, and on ext4 through both Unix paths. A dangling symbolic link counts as an existing output. If the temporary name cannot be removed after `link`, the command succeeds and names the file to delete. On NFS, `link` can report a failure although it succeeded; the command then exits 5 while the complete output exists. The content is never damaged in that case (tested by simulation, not on a real NFS mount). The directory entry itself is not flushed (`fsync` of the directory), so after a power failure a just-published file may be missing; it is never partial.

## 3. Key files

`keygen` creates the empty file with owner-only access (Windows: protected ACL with one rule for the current user; Unix: mode 0600), **reads the permissions back**, and only then writes the key. If they were not applied: exit 5, the empty file is removed, nothing secret was written. `--allow-unprotected` accepts the risk explicitly and prints a warning. Both 9p file systems were refused this way. Commands that read a key warn if it is readable by others or if this cannot be checked.

Decrypted files (M09, D-11): the temporary file is created with the same owner-only permissions, as part of the creation call, and they are read back before the first byte is written; the published file keeps them. Before M09 Windows used the ACL inherited from the directory. A file system that ignores the request is refused (exit 5) unless `--allow-unprotected` is given. Tested in M09 on NTFS, ext4, 9p (`/mnt/c`, refused) and the `\\wsl.localhost` share (refused): `data/m09/d11_*.txt`. Copying the result elsewhere gives it the permissions of the new place.

## 4. Names and paths

- The file name of an output must be valid on Windows on every system (no `<>:"|?*`, control characters, device names, trailing dot or space), so results can be copied between systems. Directory names are judged by the running system only.
- Windows device and extended-length namespaces and alternate data streams are refused.
- Unix: a pipe or device as input is refused (exit 2); a file that delivers more data than its reported length, for example `/proc` files, `/dev/zero` or a growing file, is refused (exit 5). Opening a named pipe that has no writer waits, as with other Unix tools, until Ctrl+C.

## 5. Cancellation and temporary files

Ctrl+C, SIGTERM and SIGHUP are handled: the temporary file is overwritten with zeros (best effort; SSDs and journaling file systems can keep old blocks), removed, and the exit code is 130. Acceptance interrupted 36 real decryptions of 64 MiB on each system (Ctrl+Break on Windows; SIGINT, SIGTERM and SIGHUP on Linux): every run ended with either the complete correct file or no file, and no temporary file remained. A signal in the first milliseconds, before the handler is registered, ends the process before any file exists. A signal after publication gives exit code 0, because the output is complete; 130 always means that nothing was written. In the short time between the end of a command and the end of the process the default action of the system applies, so another non-zero code with a complete output is possible. All commands that write files behave this way, including `keygen`. A hard kill can leave the temporary file.

## 6. Algorithms

| | Windows 11 | Ubuntu 22.04 |
| :--- | :--- | :--- |
| AES-256-GCM | available | available |
| ChaCha20-Poly1305 | available | available |

`dcl platform` reports this at run time. If an algorithm is missing the command fails with exit 5; nothing is substituted. That path is tested with a simulated platform only, because both systems have both algorithms.
