# Generator V4 specification (frozen at the first commit that contains it): layer-aware profiles with a provable layer branch number

**Status: EXPERIMENTAL.** Generator V4 is a deterministic profile generator of the experimental DCL-128 research cipher. It is not a new independently secure cryptographic primitive, it does not make DCL more secure than AES, and it does not give the cipher a security proof. MDS matrices, the branch number and the wide-trail vocabulary are established mathematics; the contribution of V4 is an engineering construction whose *layer* property is proved below and checked by independent code. The experimental cipher must not protect real confidential information by itself.

V0 to V3 stay frozen and byte-compatible. DCLP format version 1 is unchanged; a V4 profile is 2,505 bytes. The generator-version label 4 inside a profile is not a proof of provenance or quality; `CipherProfileGeneratorV4.MatchesGeneratedProfile` is the only provenance check.

## 1. Why V4 (what M05 measured and what M06 proved)

M05 showed that an MDS mixing matrix (branch number 5) does not make the whole 128-bit round layer optimal: V3 round layers had branch number 4 in both directions for 7,515 of 8,000 layers, 3 in some direction for 344, and only 134 of 8,000 reached 5 in both directions. M06 identified the mechanism (Proposition 3 below is a self-contained counterexample; the mechanism-study CSVs are produced by the optional `M06MechanismStudyTests` and are not stored): `RotateWords32` with a rotation amount that is not a multiple of 8 is not weight-preserving (it can merge or split bytes), and the byte permutation can leave `RotateWords32` and `MixColumnsGf256` adjacent inside the same 4-byte group. V4 removes both causes by construction.

## 2. Definitions

- Byte weight `wt(x)` = number of non-zero bytes of the 16-byte vector `x`. State bytes are numbered 0..15; *word* or *column* `c` = bytes `4c..4c+3` (rotation words and mixing columns coincide).
- `B_diff(L) = min over x != 0 of wt(x) + wt(Lx)`; `B_lin(L) = B_diff(L^T)` where `L^T` is the transpose of the 128x128 binary matrix (see DIFFUSION_ANALYSIS.md for the trace-pairing justification). The layer `L` of a round is the composition of its `PermuteBytes` (P), `RotateWords32` (R) and `MixColumnsGf256` (M) stages in the profile's order.
- A byte permutation `p` is *column-complete* if the four bytes of every input column go to four different columns. Because there are exactly four columns this is equivalent to: the 4x4 count matrix `N[c][c'] = |{j : p maps input byte 4c+j into column c'}|` equals the all-ones matrix.
- `Q`, `P'` below always denote byte permutations of the state (they permute bytes, they never change a byte's value).

## 3. Construction (frozen)

Byte stream, `Sample(n)`, the 65,536-block cap, the candidate cap of 128 attempts, the four fresh-seed attempts, 8 rounds and 5 descriptors per round are as in V3, with the stream label `ASCII("DCL-128/v4/profile")` and generator version 4:

```
block c = HMAC-SHA256( key = seed, message = ASCII("DCL-128/v4/profile") || UInt32BE(c) || 0x01 )
```

For each round, in this order (the byte-consumption order is frozen):

| Step | Draw |
|---|---|
| A | S-box exactly as V2/V3: invertible `A`, invertible `B`, byte `u`, byte `v` |
| B | **column-complete permutation** (section 3.1): 24 draws of `Sample(4)`, `Sample(3)`, `Sample(2)`; no rejection, no extra bytes |
| C | **byte-aligned rotations**: for k = 0..3, `r_k = 8 * Sample(4)`; reject the all-zero vector and redraw all four (up to 128 candidates, as V3) |
| D | Cauchy matrix, exactly the V3 construction (partial Fisher-Yates, 8 draws) |
| E | order of the three transformations: array `[2, 3, 4]`, Fisher-Yates (`i` = 2, 1; `j = Sample(i+1)`), as V3 |

Round layout: `XorRoundKey`, `SubstituteBytes`, then P, R, M in the order of step E (type codes 2, 3, 4). Conventions of the cipher are unchanged (`out[i] = in[p[i]]`; little-endian word rotated left; row-major matrix).

### 3.1 The column-complete permutation (step B)

```
for c = 0 .. 3:                                   // input column c
    sigma_c = [0,1,2,3]; for i = 0 .. 2: j = i + Sample(4 - i); swap(sigma_c[i], sigma_c[j])
    // byte j of input column c is sent to output column sigma_c[j]            (12 draws in total)
for o = 0 .. 3:                                   // output column o
    src = [0,1,2,3]; for i = 0 .. 2: j = i + Sample(4 - i); swap(src[i], src[j])
    // slot s of output column o receives the byte that input column src[s] sends to column o    (12 draws)
    for s = 0 .. 3:  c = src[s];  jj = the unique j with sigma_c[j] = o;   p[4*o + s] = 4*c + jj
```

`p` is a permutation of 0..15 (each input byte is sent to exactly one output column, and the four bytes arriving in column `o` come from four different input columns and fill the four slots), it is column-complete, and it is never the identity (the identity has `N = I`), so no identity rejection is needed. The 24 draws are made in the order `sigma_0, sigma_1, sigma_2, sigma_3, src_0, src_1, src_2, src_3`. The construction can produce every column-complete permutation: there are `(4!)^8 = 24^8 = 110,075,314,176` of them (each `sigma_c` gives `4!` choices, each output-column slot order another `4!`).

## 4. Theorems

**Theorem 1 (byte-weight conjugation).** Let `Q`, `P'` be byte permutations and `A` any invertible map of the state. Then `B_diff(Q A P') = B_diff(A)`.
*Proof.* `wt(x) = wt(P'x)` and `wt(QAP'x) = wt(AP'x)`. With `y = P'x`, `x` ranges over all non-zero vectors exactly when `y` does, so `min_x wt(x)+wt(QAP'x) = min_y wt(y)+wt(Ay)`. ∎

**Theorem 2 (V4 layer branch number).** Let `M` be a 4x4 MDS matrix over GF(2^8) and let `L` be a round layer whose stages are P, R and M in any order, where P is any byte permutation and R rotates every word by a multiple of 8 bits. Then `B_diff(L) = B_lin(L) = 5`.
*Proof.* A rotation of a 32-bit little-endian word by a multiple of 8 bits is a permutation of its four bytes, so R is a byte permutation. Whichever position M occupies, `L = Q (I_4 ⊗ M) P'` where `P'` is the product of the stages applied before M and `Q` of those after (byte permutations). By Theorem 1, `B_diff(L) = B_diff(I_4 ⊗ M)`. For `y != 0` with active column set `C`, `wt(y) + wt((I⊗M)y) = Σ_{c∈C} (wt(y_c) + wt(M y_c)) >= 5|C| >= 5`, because a 4x4 matrix is MDS iff `wt(z) + wt(Mz) >= 5` for every non-zero column `z` (DIFFUSION_ANALYSIS.md: MDS iff all 69 square submatrices are non-singular iff the differential branch number is 5). A single non-zero byte in one column attains `1 + 4 = 5` (all entries of an MDS matrix are non-zero), so `B_diff = 5`.
For the linear branch number (the complete, element-wise proof with its hypotheses is in M06_PROOF_REVIEW.md, section 4; the sketch here compresses it and is not self-contained): `L^T = P'^T (I⊗M)^T Q^T` and the transposes of byte permutation matrices are byte permutation matrices. By the trace-pairing identity (DIFFUSION_ANALYSIS.md section 3) `(I⊗M)^T = (I⊗G)(I⊗M^T)(I⊗G)^{-1}` with `G` the (symmetric, invertible) Gram matrix of the trace form, which acts on each byte separately and therefore preserves byte weight (Theorem 1 covers byte permutations only; the conjugation by the byte-wise bijection `G` needs the generalisation to weight-preserving bijections stated in M06_PROOF_REVIEW.md, G1/G2). `M^T` is MDS (its square submatrices are the transposes of those of `M`). By Theorem 1 and the same argument `B_lin(L) = 5`. ∎

The value 5 is also the maximum for this architecture. For V4 (all stages byte permutations or the mixing map) a single non-zero input byte entering the mixing stage gives total weight 5 whatever the surrounding byte permutations are. For arbitrary rotation amounts the one-line argument is not valid in every stage order (one byte can reach weight 8 after a bit rotation); the claim is then proved by applying it to `L` or `L^{-1}`, whichever has the mixing stage last (M06_PROOF_REVIEW.md, G4).

**Corollary (V4).** Every round layer of every V4 profile has `B_diff = B_lin = 5`, for every seed (this follows from the generator invariants and Theorem 2; the generator code is checked by tests, not formally verified). The Cauchy construction (V3 specification section 5) guarantees that `M` is MDS.

**Proposition 3 (the hypothesis, refuted for weight-changing stages).** The statement "an MDS matrix combined with transformations that preserve byte weight has branch number 5" is Theorem 2. The statement is false without the hypothesis: V3 draws `Sample(32)` rotations that need not be multiples of 8, such rotations merge and split bytes (the 32-bit word `[0xF0, 0x0F, 0xF0, 0x0F]` rotated left by 4 bits becomes `[0x00, 0xFF, 0x00, 0xFF]`, weight 4 to 2), and 7,866 of the 8,000 V3 layers measured in M06 have branch number below 5 in at least one direction (344 of them have 3 in some direction; m06_layers.csv (V3 rows)). Values larger than 5 are not reachable with the 4x4 mixing stage in this architecture (the upper bound above).

**Proposition 4 (alternative considered and not selected).** For the order `R, P, M` with a column-complete `P` and *arbitrary* rotation amounts, `B_diff >= 5` still holds. Proof: let `x != 0`, `b_w` the weight of word `w` of `x`, `a_w >= 1` the weight of the same word after the (word-local, invertible) rotation, `W` the number of active words and `A = max a_w`. A column-complete `P` sends the `a_w` active bytes of word `w` into `a_w` different columns, so at least `A` columns are active and, with `k_c` the number of active bytes entering column `c`, `Σ k_c = Σ a_w`. Each active column has output weight at least `5 - k_c`, so `wt(Lx) >= 5·|C| - Σ a_w`, and `wt(x) + wt(Lx) >= Σ b_w + 5A - Σ a_w >= W + (5 - W)A >= 5` for `W` = 1..4 (using `Σ a_w <= W·A`, `Σ b_w >= W`, `A >= 1`). The order `M, P, R` follows from `B(L) = B(L^{-1})`, and both linear directions from the transposes. This was confirmed experimentally (300 of 300 layers for each of the orders R,P,M and M,P,R, recomputed by `tools/research/verify_m06_independent.py`). The linear direction needs the argument of M06_PROOF_REVIEW.md G5/G6 (take the inverse of `L^T` so that the rotation comes first; rotation words, the input groups of `P` and the mixing columns must be the same 4-byte groups), not just "the transposes". V4 does not use this variant because bit-level rotations let an adversary compress active bytes (a word with four active bytes can be rotated into a word with two) which cannot raise any provable multi-round bound and breaks the byte-level argument of MULTI_ROUND_ANALYSIS.md; it also leaves only two admissible stage orders.

## 5. What V4 does and does not give

- **Proved:** every V4 layer has `B_diff = B_lin = 5`. The byte-level multi-round necessary condition of MULTI_ROUND_ANALYSIS.md applies because every stage of a V4 layer is a byte permutation or the column-wise MDS map (byte-aligned rotations are what it needs; column-completeness is not required for it, and it does not give a good multi-round bound by itself: the 4-round minimum of the model is 10 for about half of the measured windows).
- **Not proved, not claimed:** security of the cipher, resistance to any attack, optimality beyond the architecture, or that the S-box layer (always affine-equivalent to the AES S-box) adds independent strength (see PROFILE_EQUIVALENCE_ANALYSIS.md).
- **Costs:** byte-aligned rotations are byte permutations, so the rotation stage adds no bit-level mixing and, for the orders where R is adjacent to P, duplicates the information in P (255 rotation vectors give the same layer for every product `R P`); the number of distinct round layers per seed is therefore smaller than the parameter count suggests. The permutation space shrinks from 16! to 24^8 (about 2^36.7 against 2^44.3).

## 6. Limits and API

```
CipherProfile CipherProfileGeneratorV4.Generate(ReadOnlySpan<byte> seed)   // exactly 32 bytes, copied
CipherProfile CipherProfileGeneratorV4.GenerateFresh()                      // OS CSPRNG, at most 4 seeds
bool          CipherProfileGeneratorV4.MatchesGeneratedProfile(CipherProfile profile)
```

`ProfileLimits.SupportedGeneratorVersions` becomes `[0, 1, 2, 3, 4]`. Stream cap 65,536 blocks, 1,024 attempts per bounded sample, 128 candidates per candidate set (S-box matrices and the rotation vector), 4 fresh-seed attempts, as V3. The byte-consumption order (A, B, u, v, permutation, rotations, Cauchy, order) is part of the frozen specification.

## 7. Frozen vectors

Generated outside the C# implementation by `tools/research/dcl_generator_v4_oracle.py`, written from this specification. Canonical DCLP length 2505 bytes; input state bytes 00..0F; subkeys bytes 00..7F in encounter order. They are checked in `GeneratorV4Tests.External_reference_vector`; do not edit them to make a test pass.

| | A: 32 zero bytes | B: bytes 00..1F | C: 32 bytes FF |
|---|---|---|---|
| first HMAC block (v4 label) | 50c5639caca321f25cfe22777cc4671f7ccd590455ecdac5fde111ff3072101e | 892472e521aa050d3252fff2fd2c80aec3962362d5ad359c21e00b04960827e5 | b8f3690b19695597682c0fa5967247fcf24f2193e9ff3a077b9da33630b28151 |
| canonical profile SHA-256 | 3261027ef9f643c9973db753f5e6c65c08a8f37de5c12bfd46a9aa709cc77839 | 29892cc70e70ed1b5a53b5069ac99f5a78789bdcfb04e4ef7c8948495a081335 | 6d9cbded0489d5ca4acaad0c7b49d4abb2496db6d0a3602a3eea6cd8285c152c |
| round order | 51234-51324-51342-51423-51324-51243-51432-51342 | 51432-51324-51243-51324-51342-51324-51243-51243 | 51234-51324-51423-51324-51342-51234-51423-51243 |
| first mixing matrix | d3a04dc6c6a12ed3fbf2cfc9c9575efb | 41bbd265e5fc6187dd6f26fb7a4b839b | 73983d2caffc51eacc114dd2bb32f69b |
| first permutation | 3,4,15,9,8,13,6,0,7,1,14,11,12,5,2,10 | 7,11,3,12,14,10,2,6,0,15,5,8,13,1,9,4 | 6,13,9,3,5,14,0,11,15,10,1,4,7,8,12,2 |
| first rotations (bits) | 0,16,0,16 | 0,0,0,16 | 24,16,8,0 |
| final state | f5b9b40bcc1b463445c6f80f877d1019 | b13bd6a68e2116528b28f5f0895912ec | e1b905d935bbcbeb7af620b5a69c1b3e |

Interpretation notes fixed by the oracle: the rotation candidate cap mirrors V3 (128 candidates, error on the 129th); the column-complete count matrix is read as input column against output column with `out[i] = in[p[i]]`.
