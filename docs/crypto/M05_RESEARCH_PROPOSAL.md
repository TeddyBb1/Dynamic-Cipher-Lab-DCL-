# M05 research proposal: diffusion quality, branch number and dynamic MDS matrices (proposal only, nothing implemented)

## Why
M04 fixed the substitution layer. The linear layer is still unconstrained: `MixColumnsGf256` draws any invertible 4x4 matrix over GF(256) (polynomial 0x11B), and invertibility says nothing about diffusion. `PermuteBytes` and `RotateWords32` are further linear steps.

## Questions
1. **Branch number.** For the byte-wise mixing matrix `M`, compute the differential branch number `min over x != 0 of (wt(x) + wt(Mx))` (byte weight) and the linear branch number (the same for `M^T`). The maximum for a 4x4 matrix is 5, reached exactly by MDS matrices. Measure the distribution over V1/V2 matrices (the 1,000 + 128 public seeds) and the share that is MDS.
2. **Dynamic MDS.** An MDS matrix has all square submatrices non-singular. Test (exactly, over all 69 square submatrices of a 4x4 matrix) whether a bounded rejection loop on the MDS property is practical: the acceptance probability must be measured, not assumed. Alternative constructions to compare: random draw with filtering, Cauchy or Vandermonde-based parametrisations, circulant matrices with random coefficients. Any change is a new generator version (V3) with new vectors; V1 and V2 stay frozen.
3. **Whole-round diffusion.** Combined effect of the byte permutation, the 32-bit rotations and the mixing matrix: the number of rounds needed until every output byte depends on every input byte (exact dependency matrices), and the minimum number of active S-boxes over 2 to 4 rounds for the differential and linear cases (bounds, not attack claims). Note that `RotateWords32` rotates bits across byte boundaries inside a word and is not byte-aligned, which complicates the wide-trail argument.
4. **Interaction with M04.** Whether the variable `A` and `B` of V2 can be absorbed into adjacent GF(2)-linear layers (see `NONLINEAR_ANALYSIS.md` section 4), and therefore how many structurally different ciphers the profile space really contains.

## Method
Exact integer or GF(256) arithmetic, an independent Python oracle, a holdout seed set, mutation tests of the new analysis code, raw CSV and JSON data, as in M04. Literature to verify before citing: Daemen and Rijmen on the wide-trail strategy and branch numbers, MDS matrices in AES and Anubis/Khazad-type designs, and published work on key-dependent or randomised diffusion layers.

## Out of scope
Key schedule, authenticated encryption, any claim of security. The standard AEAD layer stays responsible for real confidentiality and integrity.
