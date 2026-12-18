# DCL-128 profile generator, version 2: specification

Status: M04, **experimental and unaudited**. Version 2 differs from version 1 only in how the substitution table of each round is produced. The seed and the profile are public; no key is derived from the seed. A profile labelled version 2 is **not** proof of origin, authenticity or S-box quality: decoding never regenerates, and provenance is checked only by the explicit `MatchesGeneratedProfile`. Version 1 is frozen and unchanged.

This version is frozen once released. Any change of output for any seed is a new generator version.

## 1. Parameters

| Item | Value |
| :--- | :--- |
| Generator version | 2 (DCLP format version stays 1) |
| Seed | exactly 32 bytes (public) |
| Rounds / descriptors per round | 8 / 5 (40 descriptors, 8 `XorRoundKey`) |
| Serialized size | 2,505 bytes |
| Stream label | ASCII `DCL-128/v2/profile` (18 bytes) |
| Supported generator versions | 0 (manual), 1, 2 |

## 2. Byte stream

For counter `c = 0, 1, …`: `B[c] = HMAC-SHA256(key = seed, data = ASCII("DCL-128/v2/profile") || UInt32BE(c) || 0x01)`. Blocks are concatenated and consumed from the first byte. Limits as in version 1: at most 65,536 blocks, counter never wraps, `ByteStreamExhausted` otherwise; 1,024 bytes per bounded sample; 128 candidates per parameter set. Bounded sampling and Fisher-Yates are exactly those of version 1.

## 3. Binary matrices

An 8x8 matrix over GF(2) is eight row-mask bytes `r[0..7]`. Bit 0 is the least significant bit. `M(x)` has output bit `i` equal to `parity(r[i] AND x)`. The first byte drawn for a candidate is row `r[0]`, the eighth is `r[7]`. Rank is computed by Gaussian elimination over GF(2); invertible means rank 8. The identity matrix (`r[i] = 1 << i`) is accepted.

## 4. Construction

```text
S_V2(x) = B( AES_SBOX( A(x) XOR u ) ) XOR v
```

`AES_SBOX` is the FIPS 197 table (Figure 7). A and B are invertible, u and v are bytes. The direction is fixed: `A` and `u` act on the input before the lookup, `B` and `v` on the output after it.

## 5. Generation order

For each round `r = 0 … 7`, bytes are consumed in exactly this order:

1. **Matrix A.** Up to 128 candidates, each 8 raw bytes; the first with rank 8 is accepted. The 129th would fail with `CandidateCapExceeded`. A rejected candidate has consumed its 8 bytes.
2. **Matrix B.** The same procedure, independently, on the continuing stream.
3. **u**: one raw byte. 4. **v**: one raw byte.
5. Construct the 256-byte table. No rejection based on DDT, LAT or any other observed metric.
6. **Permutation, rotation, mixing matrix, order**: exactly steps B to E of version 1 (`GENERATOR_V1_SPECIFICATION.md` section 4).

Round layout: `XorRoundKey`, `SubstituteBytes`, then the other three types in the drawn order. The profile is `CipherProfile(2, seed, rounds)` and must pass `ProfileValidator`.

## 6. Reference vectors (external, frozen)

Input state bytes `00..0F`, subkeys bytes `00..7F` in encounter order, 2,505-byte canonical profile.

| | Seed | First block | Profile SHA-256 | Final state |
| :--- | :--- | :--- | :--- | :--- |
| A | 32 × `00` | `991cc88e…cea0d` | `b1e93010bbecbfefd87ce8e512829361bdfef275388a44e52afce9f86584c819` | `32f8d79a7f96fcf6ee0364a7b459f3a0` |
| B | `00..1F` | `587e36b1…cf72` | `b681a5edcf0a34cdc107d114e0c7970b71e297acd99a82ceacaff80518457ac2` | `b5958159a199d922734a41723a63a511` |
| C | 32 × `FF` | `2c5e9c9f…71a3` | `ada3845366bd8c68f9ff3ed4e0b809d2c8b05b73986d8a8f37314fe5b4b7a5ab` | `246db6be27c9fdd8cc09cd08c61abef2` |

Round orders (A: `51243-51423-51423-51243-51234-51432-51234-51432`; B: `51243-51324-51342-51432-51324-51243-51423-51423`; C: `51324-51324-51432-51432-51243-51342-51342-51342`) and full first blocks (A `991cc88e26563ec6e41844e2bf97fd283bc889e161430f4672eafff2685cea0d`, B `587e36b145d811395be2e0d489df68b86e5cd2fcb735dff699b3ab8da712cf72`, C `2c5e9c9fcbf297f69ef11cd81c3a2d98a01defac3c806f6c05a8fdcd51c571a3`) are asserted in `GeneratorV2Tests` and reproduced by `tools/research/dcl_generator_v2_oracle.py` (independent Python, standard library).

## 7. API (`DCL.Cryptography.Generation`)

`CipherProfileGeneratorV2.Generate(ReadOnlySpan<byte> seed)`, `GenerateFresh()`, `MatchesGeneratedProfile(CipherProfile)`; constants `Version = 2`, `RoundCount = 8`, `MaxCandidateAttempts = 128`, `MaxFreshSeedAttempts = 4`. Stateless, thread-safe, seed copied. `CipherProfileGenerator` (version 1) is unchanged; the parameter draws of steps B to E and the round layout moved to the internal `ProfileParts`, shared by both versions (ADR-022), and V1 byte-for-byte compatibility is proved by the three V1 vectors and by the 1,000-seed fingerprint comparison with the independent V1 oracle.

## 8. What version 2 does not claim

It does not claim security, resistance to attacks on the full cipher, superiority to AES, or originality. It guarantees only the S-box invariants of `NONLINEAR_ANALYSIS.md`, which hold by mathematics for every profile **this generator produces**, not for every profile labelled version 2 (the validator accepts any permutation table under that label).
