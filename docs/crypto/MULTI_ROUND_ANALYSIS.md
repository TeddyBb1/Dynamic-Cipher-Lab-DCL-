# Multi-round bounds for DCL-128 profiles (M06)

Status: experimental research result. Nothing here is a security claim for the cipher. Every number is a **lower bound on the number of active S-boxes of any real trail of a given profile in a given window of rounds**, not a probability, not a hull bound and not a security level.

## 1. What is bounded

For a window of R consecutive rounds, `a_r` = number of non-zero bytes entering the S-box layer of round r. A *difference trail* is a sequence of state differences; a *linear trail* is a sequence of masks. Because the S-box layer is a byte-wise bijection, a byte of the difference (or mask) is non-zero before the layer iff it is non-zero after it (for masks: for every trail with non-zero correlation, since a mask pair `(0, u)` through a bijection has correlation 0), so `a_r` is the weight of the byte pattern `I_r` at the S-layer input.

## 2. Methods

### 2.1 Two-round lemma (any profile, proved in M05)
`a_r + a_{r+1} >= B(L_r)` where `B` is the exact byte-weight branch number of the round layer (differential direction for difference trails, linear direction for linear trails). Disjoint pairs of rounds add up, an unpaired round contributes at least 1:
`LB_lemma(R) = sum over k < floor(R/2) of B(L_{window start + 2k}) + (R mod 2)`.
V4 layers have `B = 5` (GENERATOR_V4_SPECIFICATION.md Theorem 2), hence `LB_lemma = 5 * floor(R/2) + (R mod 2)`: 5, 6, 10, 11, 15, 16, 20 for R = 2..8. This is the guaranteed floor for **every** V4 profile and every seed. The exact `B` of V3 layers (3 or 4 in the data) gives weaker lemma bounds.

### 2.2 Byte-support dynamic program (V4 only, exact within the model)
In V4 every stage of a round layer is a byte permutation or the column-wise MDS map, so `L_r = Q (I_4 (x) M) P'`. Necessary condition (MDS): a column of `I_4 (x) M` with `k >= 1` active input bytes has at least `5 - k` active output bytes, and a zero column gives a zero column. The set of byte patterns `I_1, ..., I_R` satisfying this condition in every round, with `I_1 != 0`, contains the pattern chain of every real trail. The minimum of `sum |I_r|` over this set is therefore a **lower bound** (valid in the relaxed byte-support model, soundness argument above; the two implementations agree on 896 of 896 windows but are not formally verified) for any real trail in that window. The minimum is computed exactly by a dynamic program over the `2^16` patterns per round (two independent implementations: Python numpy `tools/research/m06_byte_support_oracle.py`, and C# `ByteSupportTrailAnalyzer`, a different algorithm that enumerates the allowed output nibbles).

Soundness argument: the model uses only (a) bijectivity of the S-layer, (b) the MDS property per column, (c) that the other stages are byte permutations. It ignores the S-box difference distribution table, the actual byte values and the cancellations that may make the pattern chain unrealisable. It is therefore a relaxation: **its optimum may be strictly smaller than the minimum over real trails** and must not be read as an attainable characteristic. The chain reported in the CSV is an optimal chain of the relaxed model, not a trail.

Linear direction: a linear trail runs backwards through the layers with the transposed layers `L^T = P'^T (I (x) M^T) Q^T`. Transposed byte permutation matrices are the inverse permutations and `M^T` is MDS; the trace-pairing matrix acts byte-wise and preserves the support (Theorem 2 in the V4 specification). The linear minimum is the same dynamic program applied to the dual layers `(pa, pb) -> (pb^-1, pa^-1)` in reverse order. Because the MDS column condition `k + w >= 5` is symmetric in the input and output weights `k` and `w`, the allowed support pairs of `L^T` are the transposed pairs of those of `L`, so the two directions are mathematically one computation (the two tables are identical on all 1,848 differential/linear window pairs); the linear rows are therefore not independent evidence. The byte-wise trace-pairing step is Lemma A/B of M06_PROOF_REVIEW.md.

Validity limit: the model needs byte-aligned rotations. It is **not applicable to V1, V2 and V3** (non-aligned rotations merge and split bytes); for those only the lemma bound holds.

Self-test: the DP reproduces the published minimum numbers of active S-boxes for AES, 1, 5, 9, 25 for 1..4 rounds (Python and C# tests).

### 2.3 Bit-level MILP (attempted, not conclusive)
A bit-level MILP (scipy/HiGHS) of the support model was built and validated against brute force on toy instances (`tools/research/m06_milp_bounds.py`). On the real 128-bit layers it did not converge: six runs for four rounds (V3 and V4, seeds 0..2, 900 s limit each) ended with a proven dual bound of 1 and incumbents of 12 to 63 (raw lines: `docs/crypto/data/m06_milp_driver.log`). A dual bound of 1 is a valid but useless bound and it is not used anywhere. The byte-level DP replaces the MILP for V4; a SAT/MILP alternative for non-byte-aligned V1..V3 layers was not pursued and remains open.

Budget decision: MILP runs were stopped after the six 900 s runs showed no progress of the dual bound (it stayed at the trivial value); a further budget would not have changed the outcome by a justified amount, and the DP gives exact results in under one second per window.

## 3. Results (V4)

Raw data: `docs/crypto/data/m06_multiround_windows.csv` (Python, 50 study seeds and 16 M06 holdout seeds, every window R = 2..8 at every start, both directions: 3,696 rows) and `m06_multiround_windows_cs.csv` (C#, 10 study seeds and 6 holdout seeds: 896 rows). `crosscheck_m06_windows.py` compares the C# rows with the Python rows key by key (see section 5).

| rounds R | lemma floor (all V4) | min of DP over all windows and profiles | max | note |
|---|---|---|---|---|
| 2 | 5 | 5 | 5 | equal to the lemma (B = 5) |
| 3 | 6 | 6 | 9 | AES: 9 |
| 4 | 10 | 10 | 25 | AES: 25; 91 of 330 windows reach 25 |
| 5 | 11 | 11 | 27 | |
| 6 | 15 | 15 | 30 | |
| 7 | 16 | 16 | 38 | |
| 8 | 20 | 20 | 50 | only 4 of 66 profiles reach 50 (AES two 4-round blocks: 50); counts of active S-boxes in a relaxed model are not a comparison of security |

The linear direction gives the same distributions as the differential direction (identical tables). Distribution of the 4-round window minimum (330 windows per direction): 10 in 169, 15 in 48, 20 in 22, 25 in 91. Distribution of the 8-round minimum over the 66 profiles: 20 (4 profiles), 25 to 33 (9), 35 (31), 36 to 42 (17), 45 (1), 50 (4).

Reading: the proved layer branch number 5 guarantees the floor of the lemma for every V4 profile, but **the multi-round minimum depends strongly on the drawn permutations**: for about half of the 4-round windows the exact model minimum equals the lemma floor 10, far from the AES value 25, because a random column-complete permutation does not enforce the AES-like "every column receives one byte from each column" pattern across rounds. The dependence of active S-boxes across rounds is exactly what the DP captures and the lemma ignores. For these draws the **proved guarantee is weak** (a relaxed-model lower bound of 10 against the value 25 that AES attains). Whether real trails with 10 active S-boxes exist is open (they would need DDT-compatible byte values); this is a statement about the strength of the proof, not an attack and not a demonstrated weakness of the cipher. The 330 four-round windows are 66 profiles with up to 5 overlapping starts each, not independent samples. a V5 could filter or construct permutations so that the 4-round minimum is 25 (91 of 330 windows here already reach 25), which has not been done and would be a new generator version.

## 4. What may and may not be concluded

- May: for every V4 profile every 2-round window has at least 5, every 4-round window at least 10, the full 8-round cipher at least 20 active S-boxes in any real difference or linear trail (lemma, proved). For a given profile the DP gives the exact minimum of the relaxed model, which is a larger proven bound. Because the S-box differential uniformity is 4 and the nonlinearity 112, one active S-box has probability at most `2^-6` and absolute correlation at most `2^-3`, so, under the usual assumptions of independent round keys and Markov rounds, a fixed characteristic with N active S-boxes has expected probability at most `2^(-6N)` and absolute expected correlation at most `2^(-3N)`. These are properties of single characteristics; they bound neither a differential nor a linear hull and are not a security level. The 8-round figure of 20 counts the eighth S-box layer, which no key addition follows in generated profiles (KEY_SCHEDULE_RESEARCH.md section 2.3), so a key-recovery view should quote the 7-round floor of 16.
- May not: claim a bound on the probability of a differential or on the linear hull (many trails add up; the dependency of trails and key-dependent effects are not bounded here), claim security levels, claim that the minima are attained, claim anything for V1..V3 beyond the lemma, or compare with AES beyond the stated structural counts. No bound on differentials, hulls, integral, impossible-differential, algebraic or key-schedule attacks is claimed. The cipher stays inside standard authenticated encryption.
- Open: exact minima over real trails (with the DDT), a bound on hulls, bit-level treatment of non-aligned rotations (V1..V3), a generator that filters on the DP minimum.

## 5. Verification

- **Defect found by the cross-check (corrected, kept as evidence).** The first Python DP re-indexed the output pattern with `pb` instead of its inverse. The AES self-test could not expose it (`pb` = identity). The C# analyzer disagreed on 107 of 896 windows (both directions); a naive enumeration without profile tables (`tools/research/test_m06_byte_dp.py`) agreed with C# and not with the first Python version (8 against 7 on holdout_m06 seed 2, window start 4, R = 3). After the fix: 896 of 896 windows identical, regression test added, all Python data regenerated. Any earlier number from the uncorrected Python DP is void.

- The C# analyzer (nibble enumeration) and the Python DP (numpy, profile-count tables) are independent algorithms; both reproduce AES 1, 5, 9, 25.
- `tools/research/crosscheck_m06_windows.py`: key set derived from the design, no duplicate or missing keys, exact equality of all minima between the two implementations.
- Every DP value is at least the lemma bound of the same window (checked in the same script run; a smaller value would indicate an error in one of the two).
- Requires numpy (the byte DP oracle). Timing fields in `m06_multiround_python.jsonl` and other M06 data files are machine specific and excluded from byte comparisons. Reproduce: `python tools/research/m06_windows.py docs/crypto/data/m06_multiround_windows.csv 50 16` (about 50 s), and the C# run with `DCL_RUN_M06_WINDOWS=1` (see `M06MultiRoundWindowsTests`).
