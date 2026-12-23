# M09 experimental protocol

Status: **fixed before any M09 measurement** (committed on its own, before the experiment code produced data). Changes after that commit are listed in section 9 with their reason. Scientific basis: M09_RESEARCH_PROPOSAL.md, questions Q1 to Q4.

Statistical tests here are engineering diagnostics. Passing them is not evidence of security; failing them shows a defect only in the tested configuration.

## 1. Object under test

The keyed DCL-128 block function as used by `.dcl` mode 2: a Generator V4 profile (8 rounds; each round is `XorRoundKey`, `SubstituteBytes`, then `PermuteBytes`, `RotateWords32` and `MixColumnsGf256` in a seed-dependent order), with the 8 round keys derived by key schedule v1 (`DeriveTransformKey`, `DeriveRoundKeys`). Only the block function is measured; CBC, padding and the AEAD are out of scope. The state after round r is the state after the first r rounds of the real profile with the real round keys (r = 1 to 8). No code of the library is changed for the experiment.

## 2. Fixed inputs

All values come from SHA-256; nothing is drawn from the system random generator.

- `H(s)` = SHA-256 of the UTF-8 string `s`. A stream with label `L` is the concatenation of `SHA-256(UTF-8(L) || u32be(c))` for c = 0, 1, 2, ..., consumed in order.
- Profile seeds: `seed(dataset, i) = H("DCL-M09/seed/<dataset>/<i>")`. Datasets: `study` i = 0..127, `holdout` i = 0..31, `control` i = 0..15. No seed is added, removed or replaced after results are seen.
- Salt: `H("DCL-M09/salt")`.
- Instance stream label: `DCL-M09/<class>/<dataset>/<i>/<k>` with key index k. Draw order from that stream: the key (32 bytes for DCL, 16 bytes for AES), then the avalanche inputs, then the balance base, then the integral sets, then the linearity pairs (section 4).
- DCL keys per profile: k = 0 and 1 for `study` and `holdout`, k = 0 for `control`.

## 3. Configurations

| Class | Instances | Rounds | Role |
| :--- | ---: | :--- | :--- |
| `v4` (study) | 128 profiles x 2 keys | 1 to 8 | Object under test |
| `v4` (holdout) | 32 profiles x 2 keys | 1 to 8 | Replication; analysed in the same way, compared with study |
| `aes` | 32 keys (dataset `aes`, i = 0..31, k = 0) | 1 to 10 | Positive control: AES-128. Rounds 1 to 9 are full rounds, round 10 is the standard final round, so r = 10 is standard AES-128 |
| `affine` | 16 control profiles | 8 | Negative: every S-box replaced by `x -> x XOR 0x63`; the whole function is affine over GF(2) |
| `nomix` | 16 control profiles | 8 | Negative: every `MixColumnsGf256` removed; each output byte depends on one input byte |
| `slide` | 16 control profiles | 8 | Negative, expected to be missed: round 0 and its round key repeated 8 times (`F = f^8`), open to slide attacks |

The weakened profiles are built in test code only (manual profiles, generator version 0). Reduced-round V4 (r = 1 to 3) is an additional negative control inside the `v4` series.

The AES implementation of the experiment is checked against the .NET AES (FIPS-197 C.1 and random keys) before use.

## 4. Metrics, per instance and round

| Id | Metric | Data per instance | Flag (pre-registered threshold) | Defect it should detect |
| :--- | :--- | :--- | :--- | :--- |
| M1 | Strict avalanche matrix: `c[i][j]` = number of inputs for which flipping input bit i flips output bit j | N = 256 random inputs, 128 flips each | Any cell with `|c - N/2| / sqrt(N/4) > 5.41` (two-sided, alpha 0.001 over 16,384 cells, Bonferroni) | Incomplete or biased diffusion |
| M1b | Mean avalanche weight and its distribution | From M1 | Reported, no flag | |
| M2 | Dependency completeness: every `c[i][j] > 0` | From M1 | Any zero cell | Output bits independent of some input bit |
| M3 | Output-bit balance on structured inputs: `base XOR j`, j = 0..4095 (only the 12 low bits vary) | 4,096 inputs | Any output bit with `|n - 2048| / 32 > 4.47` (alpha 0.001 over 128 bits) | Bias on low-entropy inputs |
| M4 | Integral zero-sum: XOR of the outputs over a set of 256 inputs that differ in one byte (position s mod 16, set s = 0..15) | 16 sets | 8 or more of the 256 output bytes sum to zero (ideal: Binomial(256, 1/256), P(>= 8) about 1e-5) | Integral (square) property, Q4 |
| M5 | Linearity test: `F(x) XOR F(y) XOR F(x XOR y) XOR F(0) = 0` | 256 random pairs | 1 or more pairs | Affine function |
| M6 | Commutation with the first round (known key, structural, not a black-box test): `F(f(x)) = f(F(x))` with f = round 0 | 64 random inputs, r = 8 only | 1 or more inputs | Repeated identical rounds |

Derived per instance: the first round from which M1 and M2 are not flagged ("diffusion round"), and the same for M3 and M4.

## 5. Questions and how they are answered

- **Q1, variation between profiles:** distributions over the 256 study instances per round (minimum, quartiles, maximum, number flagged); study against holdout (two-sample Kolmogorov-Smirnov, diagnostic only); profile against key effect (correlation of key 0 and key 1 values of the same profile at rounds 2 and 3).
- **Q2, active S-box bounds:** not recomputed. The M06 data (`m06_multiround_windows_cs.csv`, 66 profiles, every window) answers the question for V4; it is summarised by the analysis script.
- **Q3, what the diagnostics miss:** table of metric against control, at 8 rounds. A metric **distinguishes** a control if at least 90 % of its instances are flagged while at most 1 % of the V4 8-round and of the AES-10 instances are flagged. Below 10 % flagged: **missed**. Otherwise **inconclusive**.
- **Q4, integral distinguisher:** the last round with M4 flagged, for V4 and AES. The data complexity is fixed at 16 sets of 256 inputs per instance and round; the proposal's ceiling of 2^32 encryptions is not approached.

## 6. Budgets and stopping rules

- Pilot: the first 8 study profiles with key 0, 4 AES keys and 2 instances of each control, full N, at most 5 minutes. It checks that the code runs and measures the time per instance. Pilot data is kept but not used in the results.
- Main run: every instance above, at most 15 minutes wall-clock. If the pilot projects more than 15 minutes, N for M1 is halved to 128 (threshold recomputed with the same formula) before the main run, and this is recorded.
- Pre-registered follow-up: every V4 or AES instance flagged at its last round (8 or 10) is run again once with 4 times the data from a fresh stream (label suffix `/followup`). A flag that does not reappear is reported as a chance result. No other reruns.
- Expected false flags in the main run at the last round: about 0.3 for M1 and for M3 over the 288 V4 and AES instances.
- No seed is selected after results are seen; no threshold is changed after results are seen.

## 7. Independent check

A Python script recomputes, with the existing Python oracles for Generator V4, the key schedule and the round function, and its own AES, every metric for a small parameter set (N = 16, 256 balance inputs, 2 integral sets, 32 linearity pairs, 8 commutation inputs) on 3 V4 instances, 1 AES instance and 1 instance per control. The C# code writes the same small-parameter rows; the two must be identical. The derived statistics and tables are produced by a Python script from the raw CSV, not by the C# code.

## 8. Recorded with every run

Script version (Git commit and the SHA-256 of this protocol), parameters, environment (OS, CPU, .NET, Python), start and end time, duration per class, raw rows (CSV) and derived statistics (JSON).

## 9. Changes after the protocol was fixed

No seed, threshold, sample size or verdict rule was changed. Recorded after the protocol commit (eae9293):

1. The pilot took 1.7 s (budget 5 min), so N was not reduced.
2. After the main results were seen, two **exploratory** analyses were added and are labelled as such in the results: Table 6 (first round with no zero avalanche cell, M2 alone, because M1 also flags chance deviations) and the relation between the diffusion round and the order of the linear layers.
3. The C# writer now ends lines with LF on every system. Before this the Windows and Linux files differed only in line endings; after it the Windows rerun is byte-identical to the Linux data.
