# `dcl` command line: complete workflow (M08)

`dcl help`, `dcl help <command>` and `dcl <command> --help` describe every option. The commands below were run on Windows 11 and Ubuntu 22.04 (`tools/m08/acceptance.py` runs the same workflow automatically).

## Build

```text
dotnet build src/DCL.Cli -c Release
```

The program is `src/DCL.Cli/bin/Release/net10.0/dcl` (`dcl.exe` on Windows). `dotnet run --project src/DCL.Cli -c Release -- <command>` also works.

## Example

```text
dcl keygen  --out my.key
dcl encrypt --key my.key --in photo.jpg --out photo.dcl
dcl inspect --in photo.dcl
dcl inspect --in photo.dcl --key my.key
dcl verify  --key my.key --in photo.dcl
dcl decrypt --key my.key --in photo.dcl --out photo-recovered.jpg
```

Compare the hashes: `Get-FileHash photo.jpg, photo-recovered.jpg` (PowerShell) or `sha256sum photo.jpg photo-recovered.jpg` (Linux).

The experimental mode of the academic project: add `--mode dcl` to `encrypt` (about 30 MiB/s in the library on the M10 test computer; it adds no proven security). ChaCha20-Poly1305: add `--aead chacha`. `decrypt` needs neither option: both are authenticated fields of the container.

## Exit codes

| Code | Meaning |
| ---: | :--- |
| 0 | Success |
| 2 | Usage: unknown or missing option, invalid path, key file of the wrong size, input over 64 MiB |
| 3 | Not a valid version 1 container (the message names the public field) |
| 4 | Authentication or decryption failed: wrong key or modified container, deliberately the same message |
| 5 | I/O, memory or platform: output exists, permission or disk error, algorithm not available, file system without owner-only permissions (`keygen`) |
| 130 | Cancelled (Ctrl+C; also SIGTERM and SIGHUP); no output was written |

## Rules

- Existing files are never overwritten; there is no `--force`. Inputs are never modified or deleted.
- An output appears under its name only when it is complete. After a cancellation or an error there is no output and no temporary file. A hard kill or a power failure can leave a `.dcl-*.tmp` file, which for `decrypt` can contain plaintext; delete it.
- `inspect` without `--key` prints `status: UNAUTHENTICATED`: anyone can write such a header. Only `--key` gives `status: AUTHENTICATED`.
- Anyone with the key file can decrypt. Without it the content cannot be recovered. `keygen` refuses a location where the file cannot be restricted to its owner, unless `--allow-unprotected` is given.
- `decrypt` creates its temporary file owner-only (Windows: protected ACL for the current user; Unix: mode 0600), checks this before the first byte is written, and the result keeps it. On a file system that ignores permissions (FAT32, exFAT, some network or bridge file systems) it writes nothing and exits 5, unless `--allow-unprotected` is given; then it warns. Encrypted outputs keep the normal permissions of the directory.
- The container does not store the original name; choose the output name yourself.
