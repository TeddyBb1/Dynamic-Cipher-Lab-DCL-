# M09 experimental results

Protocol: M09_EXPERIMENTAL_PROTOCOL.md (committed in eae9293 before any measurement). Raw rows, derived statistics and every table: `docs/crypto/data/m09/` (`m09_main.csv`, `m09_summary.json`, `m09_tables.md`). These are engineering diagnostics. They do not establish security, and passing them is not evidence of it.

## 1. Run record

| Item | Value |
| :--- | :--- |
| Instances | 320 V4 (160 profiles x 2 keys), 32 AES-128, 48 weakened (3 x 16) |
| Data | 33,024 block evaluations for the avalanche matrix, 4,096 for balance, 4,096 for integral sets, 768 for linearity, per instance and for all rounds at once |
| Duration | 44 s on Windows 11 and 45 s on Ubuntu 22.04 (WSL2), 10 threads, i7-13650HX; pilot 1.7 s |
| Reproducibility | `m09_main.csv` is byte-identical on Windows and Linux |
| Independent check | Python, with the existing V4, key schedule and round-function oracles and its own AES, recomputes all 7 small-parameter instances, every round: identical |
| Follow-up (protocol section 6) | Not needed: no V4 or AES instance is flagged at its last round |

Reproduce: section 6.

## 2. Results at the last round (Q3)

Number of flagged instances. Verdict rule (fixed before the run): a metric **distinguishes** a control if at least 90 % of its instances are flagged, and at most 1 % of V4-8 and of AES-10. It **misses** the control below 10 %.

| Metric | V4, 8 rounds | AES, 10 rounds | affine | nomix | slide | V4, 1 round | V4, 2 rounds | V4, 3 rounds |
| :--- | ---: | ---: | :--- | :--- | :--- | :--- | :--- | :--- |
| M1 avalanche matrix | 0/320 | 0/32 | 16/16 distinguishes | 16/16 distinguishes | 0/16 missed | 320/320 | 170/320 inconclusive | 90/320 inconclusive |
| M2 dependency | 0/320 | 0/32 | 16/16 distinguishes | 16/16 distinguishes | 0/16 missed | 320/320 | 170/320 inconclusive | 90/320 inconclusive |
| M3 balance, structured inputs | 0/320 | 0/32 | 0/16 missed | 16/16 distinguishes | 0/16 missed | 320/320 | 170/320 inconclusive | 106/320 inconclusive |
| M4 integral zero-sum | 0/320 | 0/32 | 16/16 distinguishes | 16/16 distinguishes | 0/16 missed | 320/320 | 320/320 distinguishes | 256/320 inconclusive |
| M5 linearity | 0/320 | 0/32 | 16/16 distinguishes | 0/16 missed | 0/16 missed | 0/320 missed | 0/320 | 0/320 |
| M6 commutation (known key) | 0/320 | n/a | 0/16 missed | 0/16 missed | 16/16 distinguishes | | | |

What the table shows:

- At 8 rounds, V4 is not separated from AES-128 by any black-box diagnostic used here. That is all it shows.
- Every diagnostic misses at least one weakened variant that is broken by construction. No black-box diagnostic detects `slide`, a cipher open to slide attacks. Balance (M3) misses a fully affine cipher. The linearity test (M5) misses a variant with no diffusion between bytes. Only M6 sees `slide`, and M6 needs the key and the round function.
- The integral test M4 reproduces the known property of AES: zero sums after 1 to 3 rounds in all 32 keys, none from round 4. This confirms that the test works.

## 3. Variation between profiles (Q1)

**Diffusion speed depends strongly on the profile.** Table 6 of `m09_tables.md`, M2 alone (first round with every avalanche cell non-zero), worst of the two keys:

| First round with full dependency | 2 | 3 | 4 | 5 | 6 | 7 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| V4 profiles (of 160) | 75 | 40 | 29 | 13 | 2 | 1 |
| AES keys (of 32) | 32 | | | | | |

- It is a property of the profile, not of the key. The two keys give the same round for 160 of 160 profiles. The Pearson correlation between key 0 and key 1 is 0.99 to 1.0 at rounds 2 to 4. At round 8 it is 0.03 to 0.11: only noise is left.
- The slowest profile, `study/3`, still has 2,048 of 16,384 avalanche cells that never flipped after 6 rounds. Its mean avalanche weight is 56 (ideal 64), and full dependency appears only at round 7 of 8. AES reaches it at round 2 of 10.
- The integral zero-sum (M4) lasts 2 rounds in every V4 instance and 3 rounds in 256 of 320. In a few profiles it lasts up to 6 rounds (clean from round 7 in 2 study instances). For AES it lasts 3 rounds in every key.
- Study against holdout: no two-sample KS test has p < 0.05 (smallest p = 0.068, over 19 non-constant comparisons, uncorrected). The holdout replicates the study: 6 of 64 holdout instances (9 %) and 26 of 256 study instances (10 %) are flagged by M1 at round 4.
- At 8 rounds every instance has a mean avalanche weight of 63.9 to 64.1 and a weight SD of 5.60 to 5.72 (ideal 64 and 5.66). The largest SAC z is 5.38 and the largest balance z is 4.19, both below their thresholds.

**Chance flags.** Two isolated M1 flags (study/2 key 1 at round 7, z = 5.50; study/113 key 1 at round 5, z = 5.62) have no zero cell, do not appear for the other key and are clean in the next round. Over 2,560 V4 instance-rounds, about 2.6 such flags are expected at the chosen alpha. They are reported as chance results.

**Exploratory, not pre-registered: cause of the slow profiles.** Table 7 of `m09_tables.md` counts transitions between two `MixColumnsGf256` steps with no `PermuteBytes` between them. A profile has such a transition between rounds 1 and 2 in 12 of the 13 profiles at round 5, in none of the 75 at round 2, and in 1 of the 2 at round 6 (`study/18` has none). The association is strong but incomplete. The cause is **not established**. A structural explanation would need the M06 byte-support analysis on these profiles; it is listed for later work.

## 4. Active S-box lower bounds (Q2)

Not recomputed (protocol section 5). M06 data for 16 V4 profiles, 896 windows, both directions (Table 5 of `m09_tables.md`):

| Rounds | Lemma floor | Minimum / median / maximum | Windows at the floor |
| ---: | ---: | :--- | ---: |
| 2 | 5 | 5 / 5 / 5 | 224 of 224 |
| 4 | 10 | 10 / 10 / 25 | 84 of 160 |
| 8 | 20 | 20 / 35 / 50 | 2 of 32 |

This matches the result above: the guarantee depends on the drawn profile, and a part of the profiles sits at the floor. The M09 data cannot tell whether the slow-diffusion profiles are the ones at the floor, because the two studies used different profiles. Noted as open.

## 5. Integral distinguisher (Q4)

With a fixed data complexity of 16 sets of 256 chosen plaintexts per instance and round (2^12 per instance, far below the proposal's ceiling of 2^32):

- AES-128: zero sums up to 3 rounds, never at 4.
- V4: up to 2 rounds always, 3 rounds in 80 % of instances, and up to 6 rounds for the slowest profiles. None at 7 or 8 rounds.

This is a distinguisher on reduced rounds only. No key-recovery attack was attempted.

## 6. Reproduction

```text
cd tests/DCL.Cryptography.Tests && dotnet build -c Release
DCL_RUN_M09=main  DCL_M09_OUT=<dir> bin/Release/net10.0/DCL.Cryptography.Tests -method "*M09_run"   # main run, about 45 s with 10 threads
DCL_RUN_M09=small DCL_M09_OUT=<dir> bin/Release/net10.0/DCL.Cryptography.Tests -method "*M09_run"   # small set for the cross-check
cd ../..
python -I tools/research/m09_crosscheck.py <dir>/m09_small.csv                               # "identical"
python -I tools/research/m09_analyze.py <dir with m09_main.csv> <repo root>                   # m09_summary.json, m09_tables.md
```

The experiment code is `tests/DCL.Cryptography.Tests/Experiments/M09Characterization.cs`. Two fast tests always run: the AES control equals FIPS-197 C.1 and .NET AES on 32 random keys, and the round split reproduces the real 8-round V4 function. The library was not changed for the experiment.

## 7. Limitations

- These are black-box statistics on 160 of 2^256 profiles, with two keys each. N = 256 for the avalanche matrix detects only large biases (|p - 0.5| above about 0.17 per cell). Small biases are out of reach by design.
- Weakened variants show what the tests miss; they say nothing about attacks the tests do not model (differential, linear, algebraic, related-key).
- Zero avalanche cells mean "never observed in 256 trials", not proven independence, although the counts (multiples of 1,024) point to whole bytes not reached.
- One machine type and two operating systems on the same hardware.
- The cause of the slow profiles is not established (section 3).
