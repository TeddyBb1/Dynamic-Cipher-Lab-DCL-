# M05 research results

Raw data: `docs/crypto/data/m05_*.csv` and `m05_*.json` (C# run) and `m05_py_*` (independent Python oracle). Reproduce (from the repository root, Python 3.12 standard library only; C# commands from `tests/DCL.Cryptography.Tests`): C# data `DCL_RUN_M05_EXPERIMENTS=1 DCL_M05_OUT=<dir> dotnet test -c Release --filter-class "*M05ExperimentTests"`; the M04 holdout regression inside it is skipped unless `DCL_M04_DATA` points at `docs/crypto/data`; Python data `python -I tools/research/m05_python_experiments.py <dir> [K=4] [T=5] [procs]` (the C# whole-round test samples 10 seeds, the Python default 4, so the comparison covers the intersection); comparison `python -I tools/research/crosscheck_m05.py <dir with both outputs>`; mutations `python tools/research/run_mutations_m05.py <repo> <workdir> <dotnet.exe> <results file>` (`MUT_ONLY=N12b` runs a subset). Timing columns (`generate_us`, `seconds`, latency fields) are the only non-deterministic content. Each statement is labelled **[measured]** (our reproducible data), **[proved]** (mathematics in the specification documents) or **[open]**. Nothing here is a security claim.

## 1. Setup

- 1,000 study seeds `SHA256("DCL-M03-study-v1" || UInt32BE(i))`, 8 rounds, so 8,000 mixing matrices and 8,000 S-boxes per generator version.
- M04 holdout (128 seeds, label `DCL-M04-holdout-v1`) used as a regression dataset; new independent M05 holdout (128 seeds, `DCL-M05-holdout-v1`). Both were run once; no parameter was tuned after seeing them.
- Differential branch number by the support-rank criterion, MDS by all 69 minors, linear branch number as the differential branch number of the transpose.

## 2. External branch-number distributions reproduced independently **[measured]**

The expected values came from the external reviewer; they appear only in assertions (the analysis code contains no expected values). The C# study and the Python oracle give identical results for all 24,000 study matrices (and all holdout matrices); the discrepancy count of `crosscheck_m05.py` is 0 over 110,316 comparisons.

| version | differential 3 / 4 / 5 | linear 3 / 4 / 5 | MDS rate |
|---|---|---|---|
| V1 | 7 / 1,860 / 6,133 | 6 / 1,861 / 6,133 | 76.66 % |
| V2 | 6 / 1,865 / 6,129 | 4 / 1,867 / 6,129 | 76.61 % |
| V3 | 0 / 0 / 8,000 | 0 / 0 / 8,000 | 100 % |

Differential and linear distributions differ for V1 and V2 (a matrix can have 3 in one direction and 4 in the other; two such matrices are fixed as unit tests). No discrepancy with the external numbers was found.

## 3. V3 S-box invariants **[measured]**

All 8,000 study S-boxes of V3, and all 1,024 + 1,024 holdout S-boxes: bijective, differential uniformity 4, nonlinearity 112, algebraic degree 7 (study S-boxes: equal in C# and Python, table digests identical; the holdout S-box metrics were computed in C# only and the holdout matrices and profiles were cross-checked).

## 4. Holdouts **[measured]**

| set | version | differential 3/4/5 | linear 3/4/5 | delta | NL |
|---|---|---|---|---|---|
| M04 holdout | V1 | 2 / 232 / 790 | 0 / 234 / 790 | 10 to 16 | 82 to 98 |
| M04 holdout | V2 | 1 / 261 / 762 | 0 / 262 / 762 | 4 | 112 |
| M04 holdout | V3 | 0 / 0 / 1,024 | 0 / 0 / 1,024 | 4 | 112 |
| M05 holdout | V1 | 0 / 224 / 800 | 2 / 222 / 800 | 10 to 16 | 82 to 98 |
| M05 holdout | V2 | 1 / 239 / 784 | 0 / 240 / 784 | 4 | 112 |
| M05 holdout | V3 | 0 / 0 / 1,024 | 0 / 0 / 1,024 | 4 | 112 |

The V1 and V2 fingerprints of the M04 holdout are identical to those recorded in M04 (regression check in the test). V3 was MDS on every unseen seed, as the Cauchy theorem predicts.

## 5. Comparison V1, V2, V3 (1,000 study seeds) **[measured]**

| quantity | V1 | V2 | V3 |
|---|---|---|---|
| profile size | 2,505 | 2,505 | 2,505 |
| distinct profiles / descriptor sequences | 1,000 / 1,000 | 1,000 / 1,000 | 1,000 / 1,000 |
| distinct mixing matrices (of 8,000) | 8,000 | 8,000 | 8,000 |
| distinct S-box tables (of 8,000) | 8,000 | 8,000 | 8,000 |
| distinct round-order signatures (of 1,000) | 999 | 999 | 1,000 |
| stream blocks per profile, mean / max | 89.8 / 93 | 24.2 / 37 | 22.1 / 33 |
| stream bytes per profile, mean | 2,857 | 757 | 692 |
| generation latency, median / p95 (µs, one machine, not a benchmark) | 176 / 247 | 191 / 483 | 218 / 366 |
| reversibility failures (serialize, deserialize, forward/inverse) | 0 | 0 | 0 |

Latency figures were taken on a loaded development machine and only indicate the order of magnitude (all around 0.2 ms). V3 consumes about 8 matrix-draw bytes per round instead of about 16 to 50, because it never rejects.

## 6. Matrix construction methods (research comparison, not part of the frozen generator) **[measured]**

8,000 matrices per method from per-seed HMAC streams with research labels (never the V3 label).

| method | MDS | attempts mean / max | bytes per matrix | candidate rejection rate |
|---|---|---|---|---|
| Cauchy (the V3 construction) | 8,000 | 1 / 1 | 8.12 | 0 |
| unconstrained invertible (V1/V2 rule) | 6,113 (76.4 %) | 1.003 / 2 | 16.05 | 0.3 % |
| bounded random MDS filter (128 candidates) | 8,000 | 1.32 / 7 | 21.17 | 24.4 % |

A bounded random MDS filter is practical (acceptance about 76 %, the cap was never reached), but it makes generation depend on the analysis routine and consumes variable bytes; the Cauchy construction gives the same guarantee with a fixed byte budget and a proof. The Cauchy family is a strict subset of the MDS matrices: the construction draws one of 256*255*...*249 (about 2^63.8) ordered 8-tuples, and adding the same constant to all eight parameters leaves the matrix unchanged (a factor 256), so at most about 2^55.8 distinct matrices can occur, whereas the matrices of V1 and V2 range over all invertible 4x4 matrices. V3 matrices are known to be Cauchy-structured, which narrows the matrix space and is public knowledge to an attacker. **[proved]**

## 7. Whole-round diffusion **[measured, with limits]**

10 sampled study seeds per version, all 8 rounds, both directions; exact byte-weight branch number of the full 128-bit round linear layer found by the binary support-rank search up to total weight 5 (229,056 byte-set pairs); every result was exact (no result was only a lower bound).

| version | differential 3 / 4 / 5 | linear 3 / 4 / 5 | min single-byte output weight over all layers |
|---|---|---|---|
| V1 | 4 / 75 / 1 | 10 / 69 / 1 | 2 |
| V2 | 12 / 67 / 1 | 16 / 64 / 0 | 2 |
| V3 | 3 / 77 / 0 | 1 / 79 / 0 | 2 |

- Every layer was invertible; mean byte-dependency density of a single layer is about 0.30 (each output byte depends on about 4.8 of 16 input bytes).
- **The MDS property of the 4x4 matrix does not transfer to the whole layer**: V3 round layers have branch number 4 (or 3), never 5 in these samples, and the improvement over V1 and V2 at layer level is small. The reason is structural (section 9 of DIFFUSION_ANALYSIS.md): rotations and the byte permutation can merge or move the weight produced by the mixing matrix.
- The single-byte minima are upper bounds, not branch numbers; the exact search gives the branch number.
- Potential (Boolean) byte dependency becomes complete after 3 to 5 rounds in these samples; this is potential dependency, not proof of diffusion.
- Sound active-S-box lower bound for 8 rounds (differential, two-round lemma, sum of `B(L_1) + B(L_3) + B(L_5) + B(L_7)`): V3 15 or 16 in the 10 samples, V1 15 to 17, V2 14 to 16. These are provable lower bounds for a fixed profile, **not** probabilities and not a security level.
- The Python oracle recomputed 192 layer-directions (4 seeds) independently: identical single-byte minima and exact branch numbers.

## 8. Findings and limits

1. Cauchy construction achieves the claimed local property exactly (proved and measured); the local property is not the whole story. **[open]** whether a dynamic generator can be designed that makes the whole 128-bit layer reach a higher branch number (M06 proposal).
2. Exact bounds over three or more rounds, probabilities of trails, and any statement about the full cipher are open and not claimed.
3. Samples of 10 seeds for the whole-layer analysis are small; the exact search is cheap enough to extend (measured: mean 0.004 s, maximum 0.05 s per layer-direction at cap 5 in C#), but the data above was fixed before looking and not tuned.

## 9. Sources (primary sources actually opened; the sources we could not open are listed below)

- Daemen and Rijmen, *AES Proposal: Rijndael* (1999), section 7.3.1 (branch number definition) and 8.2.4 (MixColumn has branch number 5). Opened.
- Daemen and Rijmen, "The Wide Trail Design Strategy", Cryptography and Coding 2001, LNCS 2260 (authors' copy): definitions of differential and linear branch number, two-round bound. Opened.
- NIST FIPS 197 (updated 2023), section 5.1.3: MixColumns matrix and 0x11B. Opened.
- Krattenthaler, "Advanced Determinant Calculus" (arXiv:math/9902004), Cauchy's double alternant. Opened.
- Malik and No, "Dynamic MDS Matrices for Substantial Cryptographic Strength" (arXiv:1108.6302): scaling an MDS matrix keeps MDS; only a minor related result. Opened.
- Schneier et al., Twofish (1998), abstract: fixed 4x4 MDS matrix with key-dependent S-boxes. Opened (abstract only).
- Mishra et al., arXiv:2405.07007: secondary source stating the branch number definitions via the transpose. Opened.
- Not verifiable here (access blocked) and therefore not cited as support: Roth and Lempel 1989, Schechter 1959, MacWilliams and Sloane, the Daemen-Rijmen book, Daemen's thesis, Nyberg 1993, Biryukov et al. 2003, Carlet's chapter, Biryukov and Shamir (SASAS), and papers on key-dependent MixColumns other than Malik-No. The statements they would support are proved in our own documents (affine invariance in GENERATOR_V2_SPECIFICATION.md, the transpose duality in DIFFUSION_ANALYSIS.md).
