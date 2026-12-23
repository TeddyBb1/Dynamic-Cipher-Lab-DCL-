# M11 integration proposal

Status: proposal, not a decision. RESEARCH_ROADMAP.md defines M11 as the adapters that connect the library to the web application, persistence and the benchmark runner. The library keeps no reference to any application project (INTEGRATION_CONTRACT.md). Nothing here changes the `.dcl` format, the cipher or the key schedule.

## 1. What the library offers after M10

- `DclContainer.Encrypt`, `Decrypt`, `VerifyAuthentication` and `ReadHeader` (INTEGRATION_CONTRACT.md section 3.9).
- Whole messages in memory, up to 64 MiB of plaintext.
- Standard mode (AES-256-GCM by default) is the recommended default. Mode 2 adds the experimental DCL-128 layer inside the same AEAD: it adds no security and is far slower than the standard mode (M10_OPTIMIZATION_RESULTS.md).
- Decryption in mode 2 uses up to 8 thread-pool workers for payloads of 256 KiB or more. The number is not configurable yet.
- Cancellation through a `CancellationToken`. No plaintext is returned before the whole container is authenticated.

## 2. Proposed adapters

| Adapter | Responsibility | Notes |
| :--- | :--- | :--- |
| Application service (`IFileProtectionService`, defined in the application, not in the library) | Encrypt, decrypt, verify; maps exceptions | `ContainerFormatException` -> "not a valid file" (400); `DecryptionFailedException` -> one generic message (wrong key and tampering must look the same); `PlatformNotSupportedException` -> server error. Pass `HttpContext.RequestAborted` as the token |
| Key provider | Supplies the 32-byte master key per file or per user | Decision for M11: a random key per file, wrapped by a key-encryption key that lives in the platform secret store, never in the database next to the containers. The library has no password input (format version 2 only, if needed) |
| Storage | Persists containers and metadata | PostgreSQL `bytea` or a file or object store. The container already carries everything needed to decrypt except the key. Store the original file name, encrypted by the application or not at all: the container deliberately does not hold it |
| Upload and download | Request size limits and temporary files | Enforce 64 MiB plus 112 bytes before reading the body. Reuse the CLI rules for temporary plaintext files: owner-only, zeroed and deleted on failure (D-11) |
| Benchmark runner | Runs `DclBench --m10` and the default tests in a container | Report figures only with their environment record (RESEARCH_ROADMAP.md sections 4 and 5) |

## 3. Constraints the application must respect

- **Memory.** A whole message is held several times during processing: input, scratch and result (peak figures in M10_OPTIMIZATION_RESULTS.md). Limit concurrent large requests per server accordingly.
- **CPU.** One mode 2 decryption of a large file can occupy up to 8 cores. Mode 2 encryption runs on one core.
- **Wording.** Never present DCL-128 as the source of protection or compare it favourably with AES or ChaCha20 (INTEGRATION_CONTRACT.md section 6).
- **Unauthenticated header.** `ReadHeader` data is unauthenticated and must not drive decisions.

## 4. Open decisions for M11

1. Key model: per-file keys wrapped by a key-encryption key (proposed), or per-user keys.
2. Where containers are stored, and the retention and deletion policy.
3. Whether to expose a public option for the number of decryption workers (needed if the server must bound CPU per request).
4. An audit log design that records operations, never keys, plaintext or file names.

## 5. Acceptance criteria (proposed)

- End-to-end tests through the application service: upload, encrypt, store, download, decrypt, with SHA-256 equality for every corpus file of M08.
- A forged or truncated container gives one generic error and no plaintext anywhere (response, logs, temporary files).
- No key in the database tables that hold containers, in logs or in exception messages (automated check).
- The library tests and the reference vectors still pass unchanged; the library references no application project.
