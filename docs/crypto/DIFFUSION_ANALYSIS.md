# Exact diffusion analysis (M05)

Status: research code, internal to the library, separate from encryption, decryption, decoding and validation. Nothing here proves the security of the experimental cipher. Established mathematics is marked **[established]**, our engineering **[ours]**, unproven statements **[open]**.

## 1. Conventions

- Field: GF(2^8) with the irreducible polynomial `x^8 + x^4 + x^3 + x + 1` (`0x11B`). A byte is a field element through its bits as polynomial coefficients (bit `k` = coefficient of `x^k`).
- A 4x4 matrix `M` is stored row-major (16 bytes). `M` acts on a vector `x` of four bytes as `(Mx)_r = XOR_c M[r,c]*x_c`.
- Byte weight `wt(x)` = number of non-zero bytes of `x`.

## 2. Branch numbers

For an invertible 4x4 matrix `M`:

```
B_diff(M)   = min over x != 0 of  wt(x) + wt(M x)
B_linear(M) = B_diff(M^T)
```

The maximum is 5 (Singleton-type bound: a single non-zero byte `x` has `wt(x) = 1` and `wt(Mx) <= 4`). **[established]** (Daemen and Rijmen).

**Why `B_linear(M) = B_diff(M^T)` (trace pairing).** For the field pairing `<a, x> = Tr(a*x)` with `Tr(z) = z + z^2 + z^4 + ... + z^128` (GF(2)-linear, non-degenerate, values in GF(2)), every linear Boolean function of a byte `x` is `x -> Tr(a*x)` for exactly one `a`. A linear approximation of `y = Mx` with output mask `b = (b_0..b_3)` (field coordinates) has `sum_r Tr(b_r y_r) = Tr(sum_r b_r sum_c M[r,c] x_c) = sum_c Tr((M^T b)_c x_c)`. So the input mask in field coordinates is `M^T b`, and the number of active bytes of input and output masks is `wt(M^T b)` and `wt(b)`. The binary masks used in practice (bit vectors `m` with `x -> parity(m AND x)`) are related to the field coordinates `a` by the GF(2)-linear bijection `D` of a byte defined by `parity(D(a) AND x) = Tr(a*x)` for all `x` (the dual-basis map: `D(a)_k = Tr(a * e_k)` where `e_k` is the field element with only bit `k` set, i.e. the byte `1 << k`). A bijection of each byte maps zero to zero and non-zero to non-zero, so byte weights of binary masks equal byte weights of field-coordinate masks. Hence the linear branch number measured on binary masks is `B_diff(M^T)`. **[established; our statement of the coordinate change is verified by tests]**: the binary 32x32 matrix `L_M` of a column map satisfies `L_M^T * D4 = D4 * L_{M^T}` where `D4 = diag(D, D, D, D)`.

## 3. Support-rank criterion (exact, no enumeration of 2^32 vectors)

Let `I` (input support) and `J` (allowed output support) be subsets of `{0,1,2,3}`, `J^c` the complement. There is a non-zero `x` with `supp(x) ⊆ I` and `supp(Mx) ⊆ J` **if and only if**

```
rank( M[J^c, I] ) < |I|
```

where `M[J^c, I]` is the submatrix with rows `J^c` and columns `I`.

*Proof.* `x` supported in `I` is a vector `x_I`. `supp(Mx) ⊆ J` means `(Mx)_r = 0` for `r` in `J^c`, i.e. `M[J^c, I] x_I = 0` (for `J^c = ∅` the system is empty and has rank 0 < |I| whenever `I != ∅`). A non-trivial solution exists iff the columns of `M[J^c, I]` are linearly dependent iff its rank is `< |I|`. QED.

**Why minimising `|I| + |J|` gives the exact branch number.** Let `F` be the set of pairs `(I, J)` satisfying the criterion with `I != ∅`.
(`<=`) Let `x*` attain the minimum `B`; put `I = supp(x*)`, `J = supp(Mx*)`. Then `(I, J) in F` and `|I| + |J| = B`, so `min_F (|I|+|J|) <= B`.
(`>=`) For any `(I, J) in F` there is `x != 0` with `wt(x) <= |I|`, `wt(Mx) <= |J|`, hence `B <= wt(x) + wt(Mx) <= |I| + |J|`. So `B <= min_F (|I|+|J|)`.
Therefore `B_diff(M) = min_F (|I| + |J|)`. For a 4x4 matrix there are `15 * 16 = 240` pairs with `I != ∅`. **[established technique; our implementation]**.

**Witness.** For a minimising pair take a kernel vector `v` of `M[J^c, I]` and extend it by zeros to `x`. By the inequalities above `wt(x) + wt(Mx) <= |I| + |J| = B` and, `B` being the minimum, equality holds. The implementation returns `x` and `Mx` and the tests recompute `wt(x) + wt(Mx)` with an independent field multiplication (bit-serial shift-and-add, not the production routine).

## 4. API behaviour for non-invertible matrices

The branch-number methods require an invertible matrix and throw `ArgumentException` for a singular one, because `wt(Mx)` can then be 0 and the quantity no longer describes a bijective layer. `Rank`, submatrix extraction, determinants and `IsMds` are defined for every matrix; `IsMds` is `false` for every singular matrix (the 4x4 minor is zero). Invalid lengths throw `ArgumentException`.

## 5. Exact rank, submatrices and determinants

- **Rank** over GF(2^8): Gaussian elimination on a copy with field inverses. **Submatrix extraction** by row and column index lists. **Determinant**: Laplace expansion over the (small) submatrix, characteristic 2 so all signs are `+`; an independent test oracle uses minors versus the production rank-based non-singularity test.
- A 4x4 matrix has `C(4,k)^2` square submatrices of size `k`: `16 + 36 + 16 + 1 = 69`.

## 6. MDS characterisation **[established]**

A 4x4 matrix `M` over a field is MDS iff all 69 square submatrices are non-singular, and then `B_diff = B_linear = 5` (transposition permutes the set of square submatrices).

*(MDS ⇒ B = 5.)* Suppose `x != 0` with `a = wt(x)`, `b = wt(Mx)` and `a + b <= 4`. With `I = supp(x)`, `J = supp(Mx)`: `M[J^c, I] x_I = 0` where `x_I` has no zero entry, and `M[J^c, I]` has `4 - b >= a` rows and `a` columns; any `a` of its rows form a non-singular `a x a` submatrix, forcing `x_I = 0`, a contradiction. So `a + b >= 5`; with the Singleton bound `B = 5`.
*(B = 5 ⇒ MDS.)* If some `k x k` submatrix `M[R, Q]` is singular, take `v != 0` with `M[R,Q] v = 0` and extend to `x` supported in `Q`: `wt(x) <= k` and `(Mx)_R = 0`, so `wt(Mx) <= 4 - k`; hence `B <= 4`.

The implementation tests MDS by the 69 minors. Branch numbers are computed by the support-rank method of section 3. Two different algorithms must agree (MDS iff `B_diff = 5` iff `B_linear = 5`); the tests and the Python oracle check this, which is an independent consistency test of both.

## 7. Cauchy matrices

See the theorem in GENERATOR_V3_SPECIFICATION.md section 5. In short: a Cauchy matrix over eight pairwise distinct elements has all square submatrices non-singular, so it is MDS by section 6. This is the classical Cauchy/Roth-Lempel construction of MDS codes. **[established]**

## 8. Whole-round 128x128 linear layer **[ours, definitions]**

The branch number of the 4x4 mixing matrix is **not** the branch number of the whole 128-bit linear layer: `PermuteBytes` moves bytes between columns and `RotateWords32` rotates bits across byte boundaries inside a 32-bit word.

**Construction.** The state bit index is `p = 8 * byte + bit` (bit 0 = least significant). The linear layer `L` of a round is the composition of its three linear stages in the profile's actual order (key addition is a translation and does not change differences; the S-box layer sits between key addition and `L`). Column `p` of the 128x128 binary matrix is `L(e_p)` for the basis vector `e_p`, obtained by running the real `Forward` of the stages on the 128 one-bit states, hence it respects the real permutation convention (`out[i] = in[perm[i]]`), little-endian word rotation and GF(256) column multiplication. The matrix is stored as 128 columns of 128 bits (column `p` = `L(e_p)`); rows (bit `p` of row `o` = whether output bit `o` depends linearly on input bit `p`) are derived once on demand.

**What is computed.**
1. Invertibility (rank 128 over GF(2)).
2. *Bit dependency matrix* = `L` itself; *byte dependency matrix*: byte `i` depends on byte `j` iff some bit of the 8x8 block `(i, j)` is set. For a single linear layer these are exact (actual) dependencies.
3. *Differential propagation*: `x -> L x` on byte weights. *Linear-mask propagation*: `m -> L^T m` (binary transpose) on binary masks, byte weights of the masks.
4. For each of the 16 input bytes and each of the 255 non-zero values, `wt(L x)` and `wt(L^T x)`: byte-weight distributions and the minimum per input byte. **These minima are upper bounds** of the unrestricted quantity: `B(L) <= 1 + min_i min_x wt(Lx)`; they are not the branch number of `L`.
5. **Exact byte-weight branch number of `L` up to a cap.** The support-rank criterion of section 3 holds verbatim over GF(2) with byte blocks: there is a non-zero `x` supported in the byte set `I` with `L x` supported in the byte set `J` iff `rank_GF(2)( L[bits(J^c), bits(I)] ) < 8 |I|`. Enumerating byte-set pairs in order of `|I| + |J| = 2, 3, ..., T` finds the exact `B(L)` if `B(L) <= T`, otherwise proves `B(L) >= T + 1`. For `T = 6` this needs about `10^6` small rank computations per round and direction. The proof of exactness is the same as in section 3. The linear case uses `L^T` in the same way. **[our application of the established criterion]**

**Potential versus actual dependency across rounds.** Boolean products of byte dependency matrices over several rounds describe *potential* paths (every S-box depends on all bits of its byte). Actual dependency of the composed nonlinear function can be smaller, and for the linear layers alone, cancellation can make the actual dependency of a product smaller than the Boolean product. The "rounds until full potential dependency" figures reported in M05_RESEARCH_RESULTS.md are therefore potential dependency, not proof of full diffusion.

## 9. Active S-box bounds

**Sound lemma (two consecutive rounds) [established argument, proved here].** Let round `r` have linear layer `L_r` after its S-box layer and let `a_r` be the number of active S-boxes (non-zero bytes of the difference entering the S-box layer of round `r`). Key addition does not change differences. A bijective S-box maps a non-zero byte difference to a non-zero difference and a zero difference to zero, so the byte weight of the difference leaving the S-box layer equals `a_r`. The difference entering round `r+1` is `L_r y` for that `y` of weight `a_r`, so `a_{r+1} = wt(L_r y)`. Therefore for every non-zero input difference `a_r + a_{r+1} >= B_diff(L_r)`. The same holds for linear masks with `B_lin(L_r)` and `L_r^T` (an S-box is active iff its output mask is non-zero; bijective S-boxes map a non-zero output mask to a non-zero input mask for non-zero correlation). With the exact `B(L_r)` of section 8 this gives a **sound** lower bound over 8 rounds: `sum_{k odd} B(L_k)` for `k = 1, 3, 5, 7`. If the capped search of section 8 does not reach a hit, only `B(L_r) >= T + 1` is known and the sum must use `T + 1` (still a sound lower bound, but not the exact branch number).

What this does **not** give: no bound on trail probabilities (that needs assumptions about independent round keys, which are outside this milestone), nothing about the number of active S-boxes over 3 consecutive rounds beyond the sum of disjoint pairs, no statement about differential or linear *hulls*, and no statement about algebraic or other attacks. The AES wide-trail guarantee is not used, because its proof relies on the byte-aligned `ShiftRows` plus `MixColumns` structure; here the rotation is not byte aligned and the permutation is arbitrary. **[open]**: exact minimum numbers of active S-boxes over 3 or more consecutive rounds for this construction, and any security conclusion for the full cipher.

## 10. Non-claims

Results of this analysis are statements about the stated linear layers and S-boxes only. They are not a security proof, not a comparison of security with AES, and not a guarantee about the full DCL cipher.
