# Nonlinear analysis: definitions, the affine-equivalence argument, and what is and is not established

Status: M04. Exact integer analysis lives in `DCL.Cryptography.Analysis.SBoxAnalyzer` (internal, separate from the pipeline and from structural validation). All quantities below are integers; probabilities and correlations are never computed.

## 1. Definitions

`S : F2^8 -> F2^8`, `a.x = parity(a AND x)`.

- **DDT**: `DDT[a,b] = #{x : S(x XOR a) XOR S(x) = b}`. **Differential uniformity** `delta = max DDT[a,b]` over `a != 0`. (The row `a = 0` holds 256 and is excluded.)
- **Walsh coefficient**: `W[a,b] = sum_x (-1)^(a.x XOR b.S(x))`, an integer in `[-256, 256]`. It is **not** a correlation (`W/256`) and not a probability.
- **LAT**: `LAT[a,b] = W[a,b]/2 = #{x : a.x = b.S(x)} - 128` (the bias numerator; `W` is even).
- **Nonlinearity**: `NL = 128 - max over all a and all b != 0 of |W[a,b]|/2`. `b = 0` is excluded because `W[0,0] = 256` belongs to the constant component.
- **Algebraic degree**: `max_{b != 0}` of the degree of the algebraic normal form of `x -> b.S(x)`, obtained by the Boolean Moebius transform.
- **Fast Walsh-Hadamard transform**: for each `b`, the transform of `f_b(x) = (-1)^(b.S(x))` evaluated at `a` is `W[a,b]`; 256 transforms of length 256.

## 2. Affine equivalence preserves the invariants (mathematical proof)

Let `S' (x) = B(S(A(x) XOR u)) XOR v` with `A`, `B` invertible linear maps on F2^8 and `u`, `v` constants. Write `A'(x) = A(x) XOR u`, an affine bijection.

**Bijectivity.** `S'` is a composition of bijections (`A'`, `S`, `y -> B(y) XOR v`).

**Differences.** `A'(x XOR a) = A'(x) XOR A(a)`, so with `x' = A'(x)` (a bijection of the domain) `S'(x XOR a) XOR S'(x) = B(S(x' XOR A(a)) XOR S(x'))`. Hence `S'(x XOR a) XOR S'(x) = b'` iff `S(x' XOR A(a)) XOR S(x') = B^-1(b')`, and
`DDT'[a, b'] = DDT[A(a), B^-1(b')]`. The maps `a -> A(a)` and `b' -> B^-1(b')` are bijections fixing 0, so the multiset of entries with `a != 0` is unchanged: `delta' = delta`.

**Walsh masks.** `W'[a', b'] = sum_x (-1)^(a'.x XOR b'.B(S(A'(x))) XOR b'.v)`. Use `b'.B(y) = (B^T b').y` and substitute `x = A^-1(x' XOR u)`: `a'.x = a'.A^-1(x') XOR a'.A^-1(u) = ((A^-1)^T a').x' XOR const`. Therefore
`W'[a', b'] = (-1)^(c) W[(A^-1)^T a', B^T b']`, with `c` a constant bit depending on `a'`, `b'`, `u`, `v` and `A` (`c = b'.v XOR a'.A^-1(u)`; checked numerically by the mathematical reviewer, sign included). The mask maps `a' -> (A^-1)^T a'` and `b' -> B^T b'` are bijections fixing 0, and the sign does not change `|W|`. Hence the set of `|W'|` over `b' != 0` equals the set over `b != 0`, and `NL' = NL`.

**Degree.** For `b' != 0`, `b'.S'(x) = (B^T b').S(A(x) XOR u) XOR b'.v`. An affine change of input variables and addition of a constant do not raise the degree of a Boolean function, and are invertible (so do not lower it). With `b = B^T b' != 0` ranging over all non-zero masks, the maximum degree is unchanged: `deg' = deg`.

## 3. Status of each statement

| Statement | Status |
| :--- | :--- |
| Invariance of bijectivity, `delta`, `NL`, degree under invertible affine equivalence | **Proof** (section 2); textbook material, not original |
| AES S-box is bijective, `delta = 4`, `NL = 112`, degree 7, no fixed points, cycle lengths 2, 27, 59, 81, 87 | **Exhaustive verification** of the FIPS 197 table by `AesSBoxTests` and by the independent Python oracle. That `delta = 4` for the inversion follows from Nyberg (EUROCRYPT 1993); the project did not re-prove it |
| Every generated V2 table has `delta = 4`, `NL = 112`, degree 7 | **Follows from the proof** (section 2) plus the exhaustive AES check, for every seed whose generation completes. **Empirically confirmed** on 8,000 + 1,024 tables by the exact analyser and by Python |
| V1 tables: distributions of `delta`, `NL` | **Empirical**, reproduced independently by Python |
| Security of the 8-round cipher, any resistance to differential or linear attacks | **Unproven hypothesis**; not claimed |

## 4. Parameters versus tables versus ciphers

- **Different affine parameters can give the same table.** The AES S-box has non-trivial affine self-equivalences: because `Inv(c x) = c^-1 Inv(x)` in GF(2^8), `AES(x) = G(AES(c x))` with `G(y) = Aff(c . Aff^-1(y))` affine, so `(A = multiplication by c, B, v)` reproduces the AES table with `A != identity` (`AffineSBoxBuilderTests`). The number of parameter tuples (`|GL(8,2)|^2 * 2^16`) is therefore **not** the number of distinct tables, and no such count is claimed. The experiments found 8,000 distinct tables among 8,000 draws, which is consistent with, but says nothing about, the total.
- **Distinct tables do not imply distinct effective ciphers.** The profile is a composition of known maps; an affine layer can be moved across adjacent linear layers (`PermuteBytes`, `RotateWords32`, `MixColumnsGf256` are linear over GF(2); `XorRoundKey` is a translation). Conjugating a round by an invertible linear map of the whole state can change the visible tables without changing the structure of the cipher, and the family of structurally distinct ciphers may be much smaller than the family of profiles. Absorption is partly settled by simple algebra: between two substitution layers the linear part is `A_(r+1) (applied to all 16 bytes) o L_r o B_r (applied to all 16 bytes)`, one GF(2)-linear map of the 128-bit state, and the constants become `A_(r+1)(L_r(v_r) XOR K_(r+1)) XOR u_(r+1)`. So every V2 cipher is exactly an SPN with the **fixed** AES S-box, round-dependent GF(2)-linear layers and transformed round-key and constant additions. What remains open (M05) is whether that combined map can be written again in the catalogue's own layer types (`PermuteBytes`, `RotateWords32`, `MixColumnsGf256`): a byte-wise `A` commutes with a byte permutation, but `MixColumnsGf256` is GF(256)-linear and does not in general commute with GF(2)-linear byte maps. The reviewer also notes that Biryukov et al. report a finite group of affine self-equivalences of the AES S-box (a figure of 2,040 was mentioned; **not verified here**), which would divide the number of distinct tables by that group order. Nothing here is a claim of security or of independence between rounds.
- Seeds do not guarantee distinct profiles (V1 and V2 both show 999 distinct order signatures among 1,000 seeds).

## 5. Fixed points

Affine equivalence does **not** preserve fixed points or cycle structure. The AES S-box has none; V2 tables have 0 to 7 (study) with a distribution close to that of V1 (random-permutation-like). Rejecting tables with fixed points would be a metric-based rejection loop and is deliberately not done.

## 6. Sources

Verified in this work by search of the bibliographic record: NIST FIPS 197, *Advanced Encryption Standard*, 26 Nov 2001, updated 9 May 2023 (no change to the S-box); K. Nyberg, *Differentially uniform mappings for cryptography*, EUROCRYPT '93, LNCS 765, pp. 55-64 (inverse mapping on GF(2^n), n even, has differential uniformity 4; a bijection and its inverse have the same uniformity); A. Biryukov, C. De Cannière, A. Braeken, B. Preneel, *A toolbox for cryptanalysis: linear and affine equivalence algorithms*, EUROCRYPT 2003, LNCS 2656, pp. 33-50; K. Kazlauskas, J. Kazlauskas, *Key-dependent S-box generation in AES block cipher system*, Informatica 20(1), 2009, pp. 23-34 (abstract read; algorithm details not verified).
Cited from background knowledge and **not re-verified here**: E. Biham, A. Shamir, differential cryptanalysis (J. Cryptology 4(1), 1991); M. Matsui, *Linear cryptanalysis method for DES cipher*, EUROCRYPT '93; J. Daemen, V. Rijmen, *The Design of Rijndael* (Springer, 2002); C. Carlet, *Boolean Functions for Cryptography and Coding Theory* (CUP, 2021); A. Biryukov, A. Shamir, *Structural cryptanalysis of SASAS*, EUROCRYPT 2001.

## 7. Project contribution

Established: affine equivalence, AES inversion properties, exact DDT/Walsh computation. Project-specific: the concrete V2 byte-consumption specification, its three frozen vectors, the test and mutation suite, and the measured comparison with V1 (none of this is original cryptographic mathematics).
