# M08 research proposal: the `.dcl` container and the next research steps

Status: proposal, not a decision. Nothing here is frozen. It builds on M07 (provisional `DCLX` envelope, key schedule v1, CBC engine, CLI demonstrator) and does not start generator V5 unless the owner decides so.

## 1. Goal of M08

Define the final `.dcl` container, replacing the provisional `DCLX` test envelope of AEAD_SPECIFICATION.md. Decide the open points that M07 deliberately left open, and connect nothing to the GUI before the format is frozen.

## 2. Container decisions to make

| Topic | M07 state | Question for M08 |
| :--- | :--- | :--- |
| Header | Fixed 90 bytes, no optional fields | Keep fixed-size and non-extensible, or a versioned TLV with strict canonical form? Keep one byte representation per logical container |
| Profile | Regenerated from the public seed (V4 only) | Allow explicit profile blocks (DCLP v1, up to 66,377 bytes) for manual and older generator profiles? That needs the bounded decoder and validation that SECURITY_MODEL.md section 5 describes, after authentication |
| Modes | 1 AEAD only, 2 DCL inside AEAD | Keep mode 1 as the default recommendation. An unauthenticated Experimental mode: keep out of the container |
| Size limit | 64 MiB whole message in memory | Chunked (STREAM-style) AEAD with per-chunk nonce and a final-chunk flag, so files are not limited by memory; the inner CBC would then need a per-chunk definition |
| Password input | Not supported (32 random byte master key) | PBKDF2/Argon2 stage producing the master key, with parameters stored in the header and authenticated; Argon2 needs a non-BCL dependency, so PBKDF2-HMAC-SHA-256 with a documented iteration floor is the standard-library choice |
| Key commitment | None (AES-GCM and ChaCha20-Poly1305 are not key-committing) | Add a key-commitment tag if multi-key or password scenarios are in scope |
| Metadata | Mode, algorithm, seed, salt, nonce, length visible | Decide what must be hidden, if anything; padding of lengths is a separate question |
| Errata | M07_SPEC_ERRATA.md | Fold into the new specifications |

## 3. Engineering tasks

1. `.dcl` specification, parser with bounded reads, canonical-form tests, fuzzing of the parser (no allocation sized by unchecked input, as in M07).
2. Chunked AEAD design and proof of ordering rules (no partial plaintext release before the chunk tag verifies; truncation detection through the final-chunk flag).
3. Atomic output and recovery behaviour for the library, not only the CLI.
4. Cross-platform check: run the M07 test suite and the CLI tests on Linux and macOS; `ChaCha20Poly1305.IsSupported` depends on the OS crypto library.
5. Performance of the DCL inner layer: M07 measured about 0.65 MiB/s against hundreds of MiB/s for AEAD alone. If the experimental layer is to stay usable, profile the pipeline (table lookups, per-step dispatch, allocation) before any design change. This is engineering only; a faster experimental layer is not a stronger one.
6. Decide, with the owner, whether the experimental layer stays an optional mode or becomes a research-only build flag.
7. Items carried over from the M07 security review and mutation testing (M07_SECURITY_REVIEW.md, data/m07_mutations_summary.md):
   - single-fetch rule for every container field once input can be file-backed or streamed (M07 finding F1 was MINOR only because input was a private array);
   - key-file protection on file systems without ACLs (F6) and an atomic no-overwrite move on Linux/macOS (F9);
   - a test method for the constant-time padding check (E23/E24 are functionally equivalent mutants) and for zeroization of stack key buffers without a key-exposing seam (L05 to L11, C73, C74);
   - CLI code in the automated mutation runner (M07 ran six CLI mutations by hand);
   - a live-set memory measurement (mutation N09) instead of allocation counts.

## 4. Research questions (cipher side)

These stay research and carry no security claim.

1. Generator V5 only if wanted: an optional final `XorRoundKey` (n = 9), a filter on the 4-round byte-support minimum (M06 found it is not guaranteed by V4's layer branch number alone), and the MILP/SAT treatment of non-byte-aligned rotations that M06 left open.
2. Independent cryptanalysis effort on the 8-round V4 structure: differential and linear bounds in the bit-exact model, integral and algebraic checks, and structural-equivalence classes (PROFILE_EQUIVALENCE_ANALYSIS.md).
3. Related-key and slide considerations of the HKDF-based key schedule, which M06 and M07 only argue informally.
4. A formal statement of the composition (DCL layer inside AEAD): the claim to prove is that the composition is as secure as the AEAD alone, which holds because the inner transform is a keyed permutation independent of the AEAD key; write it down properly or drop it.

## 5. Proposed M08 acceptance criteria

- `.dcl` format specification frozen, with an independent oracle that produces and parses containers.
- All M07 tamper, truncation, wrong-key, no-plaintext-on-failure and AEAD-before-inverse tests carried over and passing.
- Parser fuzzing report with no crash, no allocation beyond the stated cap.
- Cross-platform results (Windows, Linux, macOS) or an explicit list of what could not be tested.
- Security review and mutation run of the new code, with no unresolved critical or major findings.
- GUI integration only after the freeze, as a separate milestone.

## 6. Non-claims

No security claim for DCL-128 or for any container field beyond what the standard AEAD provides. Cost, size or complexity of an experimental layer is not security.
