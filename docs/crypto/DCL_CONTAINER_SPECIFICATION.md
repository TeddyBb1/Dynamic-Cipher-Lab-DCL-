# The `.dcl` container, format version 1 (frozen)

Status: **frozen at the M08 checkpoint commit.** Any change to a field, size, order, encoding, constant or acceptance rule is a new format version, never an edit of version 1. This format replaces the provisional M07 envelope (`DCLX`), which no longer exists in the code; a `DCLX` file is rejected (reason `Magic`; `TooShort` below 96 bytes).

DCL-128 is an experimental, unaudited research construction and adds **no** security. Confidentiality and integrity come only from a standard AEAD (AES-256-GCM or ChaCha20-Poly1305) keyed by HKDF-SHA-256 from a random 32-byte master key.

Related: KEY_SCHEDULE_SPECIFICATION.md (key derivation, unchanged), ENCRYPTION_ENGINE_SPECIFICATION.md (inner layer of mode 2, unchanged), GENERATOR_V4_SPECIFICATION.md, SECURITY_MODEL.md. Where AEAD_SPECIFICATION.md (M07) differs, this document applies.

## 1. Conventions

A byte is 8 bits. All integers are unsigned and **big-endian**. `||` is concatenation. Offsets are decimal and start at 0. `MiB` = 1,048,576 bytes. "Reject" means: stop, use no key, produce no output.

## 2. Structure

```
container = header (96 bytes) || ciphertext (P bytes) || tag (16 bytes)
```

The total length is exactly `112 + P` bytes.

## 3. Header

| Offset | Size | Field | Rule in version 1 | Reject reason |
| ---: | ---: | :--- | :--- | :--- |
| 0 | 4 | magic | ASCII `DCLC` = `44 43 4C 43` | `Magic` |
| 4 | 2 | format version | `0001` | `Version` |
| 6 | 1 | mode | `01` standard AEAD only; `02` experimental DCL-128 layer inside the AEAD | `Mode` |
| 7 | 1 | AEAD id | `01` AES-256-GCM; `02` ChaCha20-Poly1305 | `AeadId` |
| 8 | 1 | key schedule version | `01` (KEY_SCHEDULE_SPECIFICATION.md) | `KeyScheduleVersion` |
| 9 | 1 | flags | `00`; no flag is defined | `Flags` |
| 10 | 2 | generator version | mode 1: `0000`; mode 2: `0004` | `GeneratorVersion` |
| 12 | 32 | salt | any value; the writer draws it from a CSPRNG | (authenticated) |
| 44 | 12 | nonce | any value; the writer draws it from a CSPRNG | (authenticated) |
| 56 | 32 | profile seed | mode 1: all zero; mode 2: any value, drawn from a CSPRNG | `Seed` (mode 1) |
| 88 | 8 | payload length `P` | mode 1: 0 to 67,108,864; mode 2: a multiple of 16 from 16 to 67,108,880 | `PayloadLength` |

The ciphertext starts at offset 96, the tag at offset `96 + P`.

**Order of checks (normative, so that every implementation reports the same reason):** `TooShort` (fewer than 96 header bytes available, or a total length below 96), `Magic`, `Version`, `Mode`, `AeadId`, `KeyScheduleVersion`, `Flags`, `GeneratorVersion`, `Seed`, `PayloadLength`, `TotalLength` (total length differs from `112 + P`: truncated or trailing bytes). The first failing check is the reason. The 64-bit length is compared with its maximum before any conversion or addition.

**Canonical encoding.** Every field has a fixed place, a fixed size and one encoding; no field is optional, repeated or reordered; reserved bits are zero; nothing may follow the tag. Two different byte strings are therefore never the same logical container, and a duplicated field cannot be expressed: a second header or concatenated containers give `TotalLength`, and bytes inserted inside the header are rejected by the first check that fails.

## 4. Cryptographic processing

With `MK` = the 32-byte master key and the header fields above:

```
K_A        = HKDF-SHA-256(ikm = MK, salt = salt, info = "DCL-128/v1/aead" || mode || AEAD id, 32 bytes)
payload    = plaintext                                        (mode 1)
           = DCL-128 CBC with PKCS#7 padding of the plaintext (mode 2; keys from K_T, profile = Generator V4 of the seed)
ciphertext || tag = AEAD(key = K_A, nonce = nonce, AAD = the 96 header bytes, plaintext = payload)
```

The tag has 16 bytes. The AAD is the complete header exactly as read, so **every field that influences decryption is authenticated**; `mode` and `AEAD id` also enter the key derivation. Each container uses a fresh salt, hence a fresh `K_A` that encrypts one message.

## 5. Writer

The writer always writes format version 1, key schedule 1 and, in mode 2, generator 4. Order: check the key length (32), the plaintext length (0 to 64 MiB) and that the platform supports the algorithm; draw salt, nonce and (mode 2) seed (in mode 1 the seed field is written as zero); build the header; compute the payload; seal. The default is mode 1 with AES-256-GCM. An unsupported algorithm is an error, never a substitution.

## 6. Reader

0. The master key must have exactly 32 bytes; anything else is a usage error, raised before the container is examined.
1. Parse the header with the checks of section 3. No allocation depends on an unchecked field.
2. Apply the caller's policy (allowed modes, algorithms, generator versions, maximum payload), in that order; the reasons are `PolicyMode`, `PolicyAead`, `PolicyGeneratorVersion`, `PolicyPayloadLength`. A policy depends on the caller, so these reasons are outside the test vectors.
3. If the platform lacks the algorithm, fail. No other algorithm or mode is ever tried.
4. Derive `K_A` only; verify the tag and decrypt with the header bytes as AAD.
5. Only if the tag verified, and only in mode 2: regenerate and validate the profile from the authenticated seed, derive the DCL keys, run the inverse, check and remove the padding. If the resulting plaintext is longer than 64 MiB (possible only for `P` = 67,108,880 with a padding below 16, which no conforming writer produces), decryption fails.
6. Release the plaintext only after every step succeeded.

The header is copied once and only that copy is parsed, authenticated and used (single fetch). Besides usage, I/O, cancellation and platform errors (step 3), a container can fail in two ways: **format rejected** (steps 1 and 2; names a public field) and **decryption failed** (steps 4 and 5; one constant message, the same for a wrong key, a modified container and an inner failure).

## 7. Limits

| Item | Value |
| :--- | :--- |
| Plaintext | 0 to 67,108,864 bytes (64 MiB) |
| Payload `P` | mode 1: the plaintext length; mode 2: the plaintext length padded to the next larger multiple of 16, at most 67,108,880 |
| Container | 112 to 67,108,992 bytes |
| Overhead | 112 bytes; mode 2 adds 1 to 16 bytes of padding |
| Header | 96 bytes |

## 8. What is public and what is encrypted

| Information | Status |
| :--- | :--- |
| Format, key schedule and generator versions, mode, algorithm, salt, nonce, profile seed (hence the whole profile) | public, authenticated |
| Payload length (mode 1: the exact file size; mode 2: the size rounded up) | public, authenticated |
| File content | encrypted, authenticated |
| File name, path, timestamps, user, host, software name, comments | **not stored at all** |

Before the tag is verified with the owner's key, the public fields are only claims: anyone can write a well-formed header. The container name and timestamps in the file system are outside the format; a container named after its content reveals that name.

## 9. Compatibility rules

- A reader accepts exactly the versions it implements. Any other format, key schedule or generator version, mode, algorithm id or flag is rejected; there is no "best effort" reading and no downgrade.
- A new algorithm, field, generator, key schedule, larger limit, password mode or chunked encryption needs a new format version. The first 6 bytes (magic and version) keep their place and meaning in every later version.
- Generators V1 to V3 remain available in the library but are not valid in a container: no writer ever produced such a file.

## 10. Design decisions

| Question | Decision | Reason |
| :--- | :--- | :--- |
| Fixed or extensible header | **Fixed, 96 bytes** | Version 1 has no optional information. TLV would need rules for order, duplicates, unknown types and length bounds, which is the usual source of parser differences, and would gain nothing now. The version field is the extension mechanism |
| Profile representation | **32-byte seed + generator version** | A V4 profile is a deterministic function of its seed. An explicit DCLP block (up to 66,377 bytes) would add a second representation and a second parser for untrusted data, and no M08 use case needs manual or older profiles |
| File name or other metadata | **Not stored** | Not needed to recover the content; storing it raises privacy and path-traversal questions. The caller chooses the output name |
| Password input | **No** | The CLI works with random key files. Passwords need a salted slow KDF, cost limits and key commitment, that is, a new version |
| Key commitment | **No** | AES-GCM and ChaCha20-Poly1305 do not commit to the key. It matters when a reader tries several candidate keys (passwords, recipients); version 1 has exactly one random 32-byte key per operation |
| Size limit | **64 MiB stays** | The plaintext may only be released after authentication, so the message is held in memory. Larger files need chunked authenticated encryption, a separate design (M09_RESEARCH_PROPOSAL.md) |
| 8-byte length field | Yes | Costs 4 bytes and removes a layout reason for a later change; the cap is far below its range |
| Key schedule | Unchanged (`v1`) | Validated in M07. A `DCLX` envelope cannot be reinterpreted as a version 1 container because the AAD differs |

## 11. Test vectors

`docs/crypto/vectors/dcl_container_v1_vectors.json`, produced by the independent reference `tools/research/dcl_container_reference.py`, whose container layer was written from this document by an author who did not see the C# code; it reuses the Python HKDF and DCL-128 CBC oracles of M07, which are also independent of the C# code. The top-level `seed` applies to mode 2 only. All keys are synthetic. 28 valid and 82 invalid containers.

## 12. Non-claims

No security claim is made for DCL-128 or for mode 2 beyond the AEAD that encloses it. The format does not hide sizes, does not provide sender identity, freshness or replay protection, and is not certified or independently audited.
