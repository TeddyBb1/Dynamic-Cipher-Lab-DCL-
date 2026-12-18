# DCL-128 profile generator, version 1: specification

Status: M03, **experimental and unaudited**. The generator creates explicit `CipherProfile` objects from a public seed. Reversibility and structural diversity are research properties, not proof of cryptographic security. The seed and the profile are public; no secret key is derived from the seed, and keeping a profile secret is not a security measure.

This version is frozen. Any change of output for any seed is a new generator version (section 11).

## 1. Parameters

| Item | Value |
| :--- | :--- |
| Generator version | 1 |
| Seed | exactly 32 bytes (public) |
| Rounds | exactly 8 |
| Descriptors per round | exactly 5 (40 in total) |
| Serialized size (DCLP v1) | exactly 2,505 bytes |
| Type codes | 1 SubstituteBytes, 2 PermuteBytes, 3 RotateWords32, 4 MixColumnsGf256, 5 XorRoundKey |

Eight rounds is an experimental baseline for later research; it is not a claim that eight rounds are sufficient for security. The generator emits descriptors only. Eight 16-byte subkeys are supplied separately when a pipeline is built; there is no key schedule in M03.

## 2. Byte stream

For counter `c = 0, 1, 2, …` the stream block is

```text
B[c] = HMAC-SHA256( key  = seed,
                    data = ASCII("DCL-128/v1/profile") || UInt32BigEndian(c) || 0x01 )
```

- The label is 18 ASCII bytes, with no terminator, separator or extra byte. The counter is 4 bytes, big-endian. The final byte is `0x01`.
- Blocks `B[0] || B[1] || …` are concatenated and consumed sequentially from the first byte. A draw may straddle a block boundary.
- Each block equals a single-block HKDF-Expand with the seed as PRK and `label || counter` as info (the trailing `0x01` is the HKDF block index). It is **not** a continuous RFC 5869 expansion beyond its 255-block limit.
- Maximum 65,536 blocks per generation call (counters 0 to 65,535). Requesting more fails with `ByteStreamExhausted`; the counter never wraps. Each call owns its own stream state.
- Forbidden: `System.Random`, hash codes, time, machine information, platform byte order.

First block for seed `00…00` (32 zero bytes): `ee3f5bdd84d1227f26ad178657329781a5b5b36132c9dbf47fe8db21424bc315`.

## 3. Bounded sampling

`Sample(n)`, `1 ≤ n ≤ 256`: `limit = (256 div n) * n` in integer arithmetic (256 is never stored in a byte). Read one byte `x`; if `x < limit` return `x mod n`, otherwise discard `x` and repeat. At most 1,024 bytes are read per call; exhaustion fails with `SamplingExhausted`. For `n = 256` nothing is rejected.

**Fisher-Yates** over an array `a` of length `N`: for `i = N-1` down to 1: `j = Sample(i+1)`; swap `a[i]` and `a[j]`. An array of length 0 or 1 consumes no bytes.

Every individual accepted draw is exactly uniform (each result has `limit / n` preimages). This does not establish uniformity of the whole profile distribution over a finite set of seeds, and it does not establish that distinct seeds give distinct profiles.

## 4. Generation order

For round `r = 0 … 7`, bytes are consumed in exactly this order. Each of steps A to D tries at most 128 candidates; the 129th would fail with `CandidateCapExceeded`. On rejection, the next candidate is drawn from the *continuing* stream. There are no other draws, retries or quality filters (quality filtering belongs to M04 and M05).

- **A. Substitution table.** Start from `[0, 1, …, 255]`, Fisher-Yates shuffle. Reject the identity; restart from a fresh ascending array.
- **B. Byte permutation.** Start from `[0, …, 15]`, Fisher-Yates shuffle. Reject the identity.
- **C. Rotation amounts.** Draw four values `Sample(32)`. Reject the vector if all four are 0, and draw all four again.
- **D. Mixing matrix.** Read exactly 16 raw bytes as a row-major 4x4 matrix over GF(2^8), polynomial `0x11B`. Reject a singular matrix or the identity matrix; read 16 fresh bytes.
- **E. Order.** Start from `[2, 3, 4]`, Fisher-Yates shuffle once. All six orders are allowed.
- **F. Round.** Descriptors in order: `XorRoundKey` (no parameters); `SubstituteBytes` (table from A); then the three types in the order from E, each with its parameters from B, C or D. Parameters are generated in the order A to E, **not** in the shuffled order.

The profile is `CipherProfile(1, seed, rounds)` and must pass `ProfileValidator`.

## 5. Public API (`DCL.Cryptography.Generation`)

| Member | Behaviour |
| :--- | :--- |
| `CipherProfileGenerator.Generate(ReadOnlySpan<byte> seed)` | Checks the length (32) before allocating, snapshots the seed, returns the validated immutable profile. Throws `ArgumentException` for a wrong length and `ProfileGenerationException` when a fixed bound is exhausted. No file access, no shared state. |
| `CipherProfileGenerator.GenerateFresh()` | 32 bytes from `RandomNumberGenerator`, then `Generate`. If (and only if) a deterministic bound is exhausted it retries with a new seed, at most 4 seeds in total, then throws. Uniqueness is not guaranteed; the profile carries the seed actually used. |
| `CipherProfileGenerator.MatchesGeneratedProfile(CipherProfile)` | Explicit provenance check: true only for version 1 with a 32-byte seed whose regenerated profile equals the argument. Never called by decoding. |
| `ProfileGenerationException.Failure` | `ByteStreamExhausted`, `SamplingExhausted`, `CandidateCapExceeded`. |

Version 0 remains the manual-profile marker. Deserialization never regenerates a profile, and a valid DCLP profile labelled version 1 is not proof that this generator produced it.

## 6. Reference vectors

Independent Python implementation: `tools/research/dcl_generator_v1_oracle.py` (standard library only). Initial state `000102030405060708090a0b0c0d0e0f`; synthetic subkeys are the 128 bytes `00…7F` (subkey `k` is bytes `16k … 16k+15`). Each profile serializes to 2,505 bytes.

| | Seed | SHA-256 of DCLP | Type order by round | Final state |
| :--- | :--- | :--- | :--- | :--- |
| A | 32 x `00` | `9953a1fb73babada2a65f7985002c5c8c488c440b8b996200a22ed2615fbdc11` | 51324 51342 51342 51342 51234 51324 51423 51432 | `5c29abf5d054ac8b90aa92ba7911ab68` |
| B | `00…1F` | `07dd7322747acb1cfb6e3c2aa0a821479f30947ccac8aafcb978142f906ef1b1` | 51342 51324 51423 51342 51243 51243 51432 51234 | `d89cab8064119c482f151bd64b018a99` |
| C | 32 x `FF` | `78625e1770d9f1958da8fe2108575cf225f126a2b3e59f1e6e2c575c8dac5453` | 51342 51432 51324 51324 51432 51324 51324 51432 | `0088b1dae7dd144c7d76c605593e8e38` |

First stream blocks: B `774cc611d21b7a13e89d58e33a71de134803fa58925f6fab48ad44e6dd548bd1`; C `ea98c22967a139583029009a17578c649d5f4271c2283230743719033c45b981`. The vectors are verified in C# (`GeneratorVectorTests`), and the inverse execution recovers every intermediate state.

## 7. Resource bounds

At most 65,536 stream blocks; at most 1,024 bytes per `Sample`; at most 128 candidates per parameter set. Observed over 1,000 study seeds: 89.8 blocks on average per profile (see M03_EXPERIMENT_RESULTS.md).

## 8. Order signatures

Each round has `3! = 6` possible orders of its linear layer, so the generator can express `6^8 = 1,679,616` round-order signatures. This is a count of expressible signatures, **not** a count of proven distinct encryption functions.

## 9. Uniqueness terminology

Keep apart: *seed uniqueness*; *canonical serialized profile uniqueness* (the seed is part of the encoding, so a fingerprint difference alone shows nothing about structure); *transformation parameter diversity*; *structural order diversity*; *effective transformation diversity* (only observable by sampling).

## 10. Limitations

Experimental, unaudited. Eight rounds are a baseline, not a security claim. No quality filter: weak tables, diagonal matrices and rotation vectors that are multiples of 8 can be generated. No claim of security beyond AES, uniqueness or production readiness is made.

## 11. Versioning policy

Output for a given version and seed is frozen forever (the supported generator versions are now 0, 1 and 2; version 2 is specified in `GENERATOR_V2_SPECIFICATION.md`); stored profiles never depend on the generator (ADR-003). Any change to the label, counter encoding, sampling, shuffle, step order, round count, filters or caps is a new generator version with its own label (`DCL-128/v2/profile`), its own vectors, and the old version stays available for reproduction. `ProfileLimits.SupportedGeneratorVersions` lists 0 and 1.
