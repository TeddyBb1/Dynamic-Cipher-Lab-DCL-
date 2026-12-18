# M04 research proposal: nonlinear transformation quality (proposal only, nothing implemented)

## Goal
Measure the quality of the substitution tables that generator V1 produces and decide, reproducibly, whether to filter them. Generator V1 deliberately applies no quality filter.

## Measurements
1. **Differential Distribution Table (DDT).** `DDT[a][b] = #{x : S(x ⊕ a) ⊕ S(x) = b}` for `a ≠ 0`. Differential uniformity `δ = max DDT[a][b]` over `a ≠ 0`. For the AES S-box `δ = 4`; a uniformly random permutation of 256 elements typically has a larger `δ`.
2. **Linear Approximation Table (LAT).** `LAT[a][b] = #{x : a·x = b·S(x)} − 128`. Maximum absolute entry for `b ≠ 0`; **nonlinearity** `NL = 128 − max|LAT|`. For the AES S-box `NL = 112`.
3. **Comparison against the AES S-box** as a reference point, and against the distribution of tables produced by V1 over a large public seed set (for example 10^5 to 10^6 seeds).
4. Optional: algebraic degree, fixed points, cycle structure, and for matrices the branch number and the MDS property (invertibility alone says nothing about diffusion).

## Method
- Implement the measures as separate analysis code with exact integer arithmetic (a 256x256 table needs 65,536 entries per measurement; cost is trivial) and cross-check with an independent oracle written in another language.
- Report the distribution of `δ`, `NL` and related statistics over the seeds, with the seeds and generator version recorded; compare with the theoretical distribution for random permutations before drawing conclusions.
- Controls: the AES S-box, the identity-adjacent swap table, and V1-generated tables.

## Candidate selection and quality filtering
Any filter (reject `δ > t` or `NL < t`) is a new generator version (V2, new label and vectors; V1 stays frozen). Selection must be reproducible: thresholds fixed before the data are examined, bounded retries, and explicit bias accounting, because rejection changes the distribution of profiles. The effect on uniformity of the remaining draws must be measured, not assumed.

## Out of scope for M04
Full differential and linear trail analysis of the whole 8-round construction, avalanche benchmarks (Member 4), key schedule, and any claim of security. A good S-box is necessary-looking evidence, not proof.
