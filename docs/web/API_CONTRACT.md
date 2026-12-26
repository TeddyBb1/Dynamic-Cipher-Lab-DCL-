# DCL web API contract (application version 1.0.0)

The server is `src/DCL.Api` (ASP.NET Core, .NET 10). By default it listens on `http://127.0.0.1:5288` only, and it serves the UI from the same origin. All cryptography is done by `DCL.Cryptography` (`DclContainer`); the API adds no cryptography.

## Common rules
- **Host.** Requests must name `localhost`, `127.0.0.1` or `[::1]`; any other Host gets 400 `bad_host` (DNS-rebinding protection). Listening on a non-loopback address, or any `Kestrel:Endpoints` configuration, is refused at startup unless `Dcl:AllowRemote=true`.
- **Writes.** Every `POST /api/*` must carry `X-DCL-Client: web`. Paths are matched without regard to letter case, and so are these rules.
  - If an `Origin` header is present, it must equal the server's own scheme, host and port.
  - On any `/api` request, a `Sec-Fetch-Site` header must be `same-origin` or `none`.
  - Otherwise the answer is 403 `cross_origin`. The server never answers CORS preflights.
- **Binary bodies.** `Content-Type: application/octet-stream` with a declared `Content-Length`. Missing length gives 411; the wrong type gives 415. For encrypt, decrypt and verify the body is `key (exactly 32 bytes) || data`, so the key never appears in a URL, header, form field or log, and no multipart temporary file is written.
- **Limits.**
  - Encrypt: plaintext 0 to 67,108,864 bytes.
  - Decrypt and verify: container up to 67,108,992 bytes.
  - A larger declared length gets 413 `too_large` before any byte is read. A shorter one gets 400 `too_short`.
- **Concurrency.** At most `Dcl:MaxConcurrentOperations` operations run at once (default 2, range 1 to 8). The slot is taken before the body is allocated. A request that finds every slot taken gets 503 `busy` with `Retry-After: 2`.
- **Cancellation.** Closing the request stops the operation (mode 2 checks every 4,096 blocks) and frees the slot. No output is produced.
- **Responses.**
  - Every `/api` response carries `Cache-Control: no-store`.
  - Every response carries `X-Content-Type-Options: nosniff`, a strict CSP and `Referrer-Policy: no-referrer`, and no `Server` header.
  - Binary responses carry `Content-Disposition: attachment` and `Server-Timing: kernel;dur=<ms>`, the time spent in the library.
- **Errors.** JSON `{"error": code, "message": text, "reason"?: text}`. Messages are constant per code and contain no key, plaintext or stack trace.

| Status | `error` | Meaning |
| :--- | :--- | :--- |
| 400 | `bad_option`, `too_short`, `incomplete_body`, `bad_host` | Request malformed |
| 403 | `cross_origin` | Not from this application |
| 413 | `too_large` | Above the 64 MiB format limit |
| 422 | `format_rejected` (+ `reason`) | Public structure invalid. Reasons are the library's `ContainerFormatReason` (`Magic`, `Version`, `TotalLength` ...) |
| 422 | `decryption_failed` | Wrong key **or** modified container: one constant answer |
| 501 | `unsupported_algorithm` | The AEAD is not available on this platform; no fallback |
| 503 | `busy` | All operation slots in use |
| 500 | `internal` | Unexpected; constant body |

## Endpoints

| Method and path | Body | Success |
| :--- | :--- | :--- |
| `GET /api/info` | none | JSON: versions, limits, modes, platform algorithm support, `max_concurrent_operations` |
| `POST /api/keys` | empty | 32 random bytes (`application/octet-stream`); the same format as a CLI key file |
| `POST /api/encrypt?mode=aead\|dcl&aead=aes\|chacha` | key ‖ plaintext | The `.dcl` container (112 + P bytes in mode 1; 112 + P rounded up to 16 in mode 2). Defaults: `aead`, `aes`. Any other value gives 400 |
| `POST /api/decrypt` | key ‖ container | The plaintext, sent only after the library authenticated the whole container |
| `POST /api/verify` | key ‖ container | `{"authentic": true\|false}`. AEAD check only; the DCL layer is never run and no plaintext is produced. Format errors give 422 |
| `POST /api/inspect[?total=N]` | The container, or only its first ≥ 96 bytes with `total` = the real length | JSON header view, `"authenticated": false`. In mode 2 it also contains `profile` (below), generated from the **unauthenticated** seed |
| `GET /api/profile?seed=<64 hex>` | none | Profile view of Generator V4 for that public seed |
| `GET /api/profile/sample` | none | Profile view of a fresh random seed (not used by any file) |

**Header view fields**
- `format_version`, `mode` / `mode_code`, `aead` / `aead_code` / `aead_name` / `aead_supported`.
- `key_schedule_version`, `generator_version` (0 in mode 1).
- `payload_length`, `container_length`.
- `plaintext_min_length` / `plaintext_max_length`: equal in mode 1; in mode 2 the PKCS#7 padding range.
- `salt_hex`, `nonce_hex`, `seed_hex`.

**Profile view**
- `generator_version`, `seed_hex`.
- `fingerprint_sha256`: SHA-256 of the canonical DCLP v1 encoding, with `canonical_bytes` its length.
- `transformation_count`.
- `rounds[].steps[]`, each step with `kind` and the fields for that kind:

| `kind` | Fields |
| :--- | :--- |
| `substitute` | `table` (256 entries) and `sbox` (`bijective`, `differential_uniformity`, `nonlinearity`, `algebraic_degree`, `fixed_points`, `cycles`, `longest_cycle`) |
| `permute` | `map` (16 entries, `out[i] = in[map[i]]`) |
| `rotate` | `rotations` (4 entries, bits, little-endian words) |
| `mix` | `matrix` (16 entries, row-major, GF(2^8) with polynomial 0x11B) and `diffusion` (`mds`, `differential_branch_number`, `linear_branch_number`) |
| `xor_round_key` | `subkey_index` only. Subkeys are derived from the master key and are never computed or returned |

The metrics are the library's own analyzers (`SBoxAnalyzer`, `DiffusionAnalyzer`).

## Example (curl)
```sh
H='-H X-DCL-Client:web -H Content-Type:application/octet-stream'
curl -s -X POST -H X-DCL-Client:web http://127.0.0.1:5288/api/keys -o file.key
cat file.key report.pdf > req.bin && curl -s -X POST $H --data-binary @req.bin 'http://127.0.0.1:5288/api/encrypt?mode=aead&aead=aes' -o report.pdf.dcl
cat file.key report.pdf.dcl > req.bin && curl -s -X POST $H --data-binary @req.bin http://127.0.0.1:5288/api/decrypt -o report.out.pdf
```
Containers and keys are interchangeable with the CLI (`dcl decrypt --key file.key --in report.pdf.dcl --out x.pdf`). Tests: `tests/DCL.Api.Tests` (`SecurityTests.CliAndWebContainersAreInterchangeable`).
