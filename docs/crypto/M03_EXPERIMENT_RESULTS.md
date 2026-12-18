# M03 experiment results: structural diversity of generator V1

These are **observations of structure, not measurements of security**. Nothing here shows that a profile resists any attack, that two profiles compute different functions, or that the distribution of profiles is uniform.

## Procedure
- Seeds: `seed[i] = SHA-256(ASCII("DCL-M03-study-v1") || UInt32BE(i))`, `i = 0 … 999`.
- For every seed: generate with `CipherProfileGenerator`, then check (test `DiversityStudyTests`): validator acceptance; 8 rounds and 40 descriptors; exactly 8 `XorRoundKey`; DCLP round trip and stable fingerprint; regeneration gives the same bytes; the experimental pipeline builds with synthetic subkeys `00…7F` and both `Inverse(Forward(x)) = x` and `Forward(Inverse(x)) = x` hold; forward output differs from the input.
- "Descriptor sequence excluding seed and provenance" = SHA-256 of the DCLP encoding of the same 8 rounds relabelled as a manual version 0 profile with no seed.
- Latency: Stopwatch around each `Generate` call after 20 warm-up calls; serialization and pipeline checks excluded; not asserted by any test (hardware dependent).
- Data: `docs/crypto/data/m03_diversity_summary.json`, `m03_per_seed.csv`, `m03_controls.csv`. Regenerate with `DCL_M03_EXPORT_DIR=<dir> dotnet test -c Release --filter-class "*DiversityStudyTests"` from the test folder. An independent Python run (`tools/research/dcl_generator_v1_oracle.py --study`) reproduced the seed, fingerprint, descriptor fingerprint and order signature of all 1,000 rows exactly.
- Environment: .NET 10.0.12, Windows 11 (10.0.26200), x64, 20 logical processors, Release.

## Results (actual run)
| Observation | Value |
| :--- | :--- |
| Profiles generated, all valid | 1,000 |
| Serialized size | 2,505 bytes for every profile |
| Distinct seeds | 1,000 (by construction) |
| Distinct canonical fingerprints | 1,000 (the seed is in the encoding, so this is expected and shows nothing about structure) |
| Distinct descriptor sequences, seed excluded | 1,000 |
| Distinct order signatures (of 6^8 = 1,679,616 possible) | **999**: seeds 528 and 741 share `51243-51243-51324-51342-51342-51423-51432-51342` |
| Distinct substitution tables / permutations / matrices (of 8,000 each) | 8,000 / 8,000 / 8,000 |
| Distinct rotation vectors (of 8,000) | 7,974 (26 repeats) |
| Rejected candidates | substitution 0, permutation 0, rotation 0, **matrix 28** (about 0.35% of 8,000 matrix draws) |
| Stream blocks per profile | mean 89.8 (total 89,792; 2,857,485 bytes consumed); budget 65,536 |
| Generation latency (µs) | min 143, median 184, mean 242, p95 464, max 6,477 |

Order of the linear layer by round (counts of 1,000; expected about 166.7 each if uniform): between 139 and 203 across all 48 cells; the full table is in the JSON. No uniformity test was applied.

## Reading the numbers
- Order-signature collisions: with 1,000 seeds and 1,679,616 signatures, about `1000² / 2 / 1,679,616 ≈ 0.30` colliding pairs are expected; one was observed. The rotation repeats (26) are in line with about 30 expected among 8,000 draws from about 1.05 million vectors. These are consistent with independent draws, but a single run cannot confirm that.
- The matrix rejection rate matches the probability that a random 4x4 matrix over GF(2^8) is singular (about 0.39%).
- Substitution, permutation and identity rejections were never needed: their probabilities (`1/256!`, `1/16!`) are negligible. Those paths are tested with scripted sources.
- The generator can express `6^8` signatures; that is not a count of distinct encryption functions. Different parameters or orders do not imply different effective functions, and equal functions are possible in principle.

## Controls prepared for later experiments (manual version 0 profiles, no seed, 2,473 bytes)
- **Control A:** generated parameters, fixed order Permute, Rotate, Mix in every round.
- **Control B:** the round parameters of seed 0 repeated in all 8 rounds, fixed order.
- **Control C:** generated parameters and generated order, relabelled version 0.
Fingerprints for study indices 0 to 9 are in `m03_controls.csv`. Member 4's benchmark suite is not started.
