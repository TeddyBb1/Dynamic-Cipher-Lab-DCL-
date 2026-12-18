# Generator V3 specification (frozen): affine AES S-boxes and Cauchy MDS mixing matrices

**Status: EXPERIMENTAL.** Generator V3 is a deterministic profile generator of the experimental DCL-128 research cipher. It is not a new independently secure cryptographic primitive. The Cauchy construction of MDS matrices and the affine equivalence of S-boxes are established mathematics. V3 makes **no** claim to be more secure than AES. The experimental DCL cipher must not protect real confidential data on its own; standard authenticated encryption stays responsible for real confidentiality and integrity.

Generator versions V1 and V2 remain permanently frozen. DCLP format version 1 is unchanged; a V3 profile is exactly 2,505 bytes, like V1 and V2. The label "generator version 3" inside a profile is not a proof of provenance or quality; only `CipherProfileGeneratorV3.MatchesGeneratedProfile` checks provenance (by regeneration), and decoding never calls it.

## 1. Public API

```
CipherProfile CipherProfileGeneratorV3.Generate(ReadOnlySpan<byte> seed)   // seed: exactly 32 bytes, copied
CipherProfile CipherProfileGeneratorV3.GenerateFresh()                      // 32 bytes from the OS CSPRNG, at most 4 seeds
bool          CipherProfileGeneratorV3.MatchesGeneratedProfile(CipherProfile profile)
```

`ProfileLimits.SupportedGeneratorVersions` becomes `[0, 1, 2, 3]`. Public V1 and V2 APIs are unchanged.

## 2. Byte stream

Block `c` (counter `c` = 0, 1, 2, ...) is

```
HMAC-SHA256( key = seed,  message = ASCII("DCL-128/v3/profile") || UInt32BE(c) || 0x01 )
```

Blocks are concatenated and consumed from the start. The counter never wraps; at most 65,536 blocks (2,097,152 bytes) per generation, then `ByteStreamExhausted`. `Sample(n)` (1 to 256) is the existing unbiased sampler: `limit = floor(256/n)*n`; a byte `x < limit` is accepted as `x mod n`, otherwise discarded; at most 1,024 bytes are discarded per call, then `SamplingExhausted`. Other preserved bounds: 128 candidate attempts per rejection-sampled parameter, 4 fresh seeds in `GenerateFresh`, 8 rounds, 5 descriptors per round.

## 3. Round construction (rounds 1 to 8, in order)

Type codes: `SubstituteBytes = 1`, `PermuteBytes = 2`, `RotateWords32 = 3`, `MixColumnsGf256 = 4`, `XorRoundKey = 5`.

| Step | Draw (exactly in this order) |
|---|---|
| A | invertible 8x8 binary matrix `A` (V2 rule: up to 128 candidates of 8 raw bytes, each a row; accept if GF(2) rank is 8, identity allowed); invertible `B` the same way; byte `u` (one raw byte); byte `v` (one raw byte); table `S(x) = B(AES(A(x) XOR u)) XOR v` |
| B | permutation of 16 bytes: identity array, Fisher-Yates (`i` from 15 down to 1, `j = Sample(i+1)`, swap); reject the identity permutation and redraw (up to 128 candidates) |
| C | four rotations `r_k = Sample(32)`, k = 0..3; reject all four zero and redraw (up to 128 candidates) |
| D | **Cauchy matrix** (section 4) |
| E | order of the three remaining transformations: array `[2, 3, 4]`, Fisher-Yates (`i` = 2, 1; `j = Sample(i+1)`) |

**Conventions fixed by review (MINOR-1 to MINOR-3 of the mathematical review).**
- *Binary matrices `A`, `B`:* the matrix is given by eight raw bytes `row_0..row_7`; the matrix applied to a byte `x` has output bit `i` (bit 0 = least significant) equal to `parity(row_i AND x)`. The reversed bit order gives a different profile (different SHA-256 and final state for Vector A), so this convention is part of the frozen specification. `A(x)` is applied before the translation by `u`; `B` is applied after the AES S-box; `v` is XORed last.
- *Rejected candidates:* when a candidate (matrix `A` or `B`, permutation, rotation vector) is rejected, the whole candidate is redrawn from fresh stream bytes, continuing the stream; a rejected candidate's bytes are consumed. The cap of 128 counts candidates; exhaustion raises `CandidateCapExceeded`. The identity permutation and the all-zero rotation vector are not exercised by the three vectors; unit tests with scripted byte sources cover them.
- *DCLP descriptor parameters:* `XorRoundKey`: 0 bytes; `SubstituteBytes`: the 256-byte table `S[0..255]`; `PermuteBytes`: `p[0..15]`; `RotateWords32`: `r_0..r_3`; `MixColumnsGf256`: the 16 matrix bytes row-major. Each descriptor is serialised as type byte, `UInt16BE` parameter length, parameters; a round is serialised as its descriptor count byte (5) followed by its descriptors; the profile is `'DCLP'`, format version byte 1, `UInt16BE` generator version, seed length byte 32, the seed, the round count byte 8, then the rounds (41 + 8 x 308 = 2,505 bytes).

Round layout: `XorRoundKey (5)`, `SubstituteBytes (1)` with the table of step A, then the transformations `PermuteBytes`, `RotateWords32`, `MixColumnsGf256` in the order of step E, carrying the parameters of steps B, C and D. Steps A, B, C and E are byte-for-byte the V2 rules; V3 differs from V2 only in step D (the matrix draw) and the stream label.

Conventions of the cipher (unchanged): the state is 16 bytes; `PermuteBytes` computes `out[i] = in[p[i]]`; `RotateWords32` treats `state[4w..4w+3]` as a little-endian 32-bit word and rotates it left by `r_w`; `MixColumnsGf256` treats `state[4c..4c+3]` as a column vector `x` and computes `out = M x` over GF(2^8) with polynomial `0x11B`, `M` row-major (`out[row] = XOR_j M[4*row+j] * x[j]`). `XorRoundKey` XORs the next 16 bytes of the subkey material (encounter order).

## 4. Step D: exact Cauchy construction (byte-consumption order frozen)

```
pool = [0, 1, 2, ..., 255]
for i = 0 .. 7 (inclusive):
    j = i + Sample(256 - i)        // one bounded draw per i; 8 draws in total
    swap(pool[i], pool[j])
x = pool[0..3];  y = pool[4..7]
for i, j in 0..3:   M[i,j] = Inverse_GF256( x[i] XOR y[j] )      // row-major, 16 bytes
```

- Zero is a valid selected element. The eight selected elements are pairwise distinct (they are distinct positions of a permutation of 0..255), so every denominator `x_i XOR y_j` is non-zero.
- No scaling, no extra random parameter, no rejection based on MDS, no extra bytes consumed after step D. Step D consumes exactly the bytes of the eight `Sample` calls (`Sample(256)`, `Sample(255)`, ..., `Sample(249)`), including any rejected bytes of those calls.
- `Inverse_GF256(a) = a^254` (`Inverse_GF256(1) = 1`). The matrix has no zero entry and is never the identity, so the generic validator never rejects it.
- Serialisation: the 16 bytes in row-major order as the parameters of the `MixColumnsGf256` descriptor.

## 5. Theorem: every square submatrix of the matrix of step D is non-singular

Let `K` be a field of characteristic 2 (here GF(2^8)), `x_0..x_3`, `y_0..y_3` eight pairwise distinct elements and `C[i,j] = 1/(x_i + y_j)`.

**Cauchy determinant (classical, quoted for reference).** For `n x n` Cauchy matrices, `det C = prod_{i<j} (x_j - x_i)(y_i - y_j) / prod_{i,j} (x_i + y_j)` (signs are irrelevant in characteristic 2). Non-singularity does not need the closed formula; this self-contained argument suffices:

*Lemma.* If `x_0..x_{n-1}` are pairwise distinct, `y_0..y_{n-1}` are pairwise distinct and `x_i != y_j` for all `i, j`, then `C = [1/(x_i + y_j)]` is non-singular. *Proof.* Let `C v = 0`. Put `f(t) = sum_j v_j / (t + y_j) = P(t) / prod_j (t + y_j)` with `deg P <= n-1`. For every `i`, `f(x_i) = 0` and `prod_j (x_i + y_j) != 0`, so `P(x_i) = 0`: `P` has `n` distinct roots and degree `<= n-1`, hence `P = 0`. Then `P` is the zero polynomial; evaluating `P(t) = sum_j v_j prod_{l != j} (t + y_l)` at `t = y_k` leaves only the term `j = k`, so `0 = v_k prod_{l != k} (y_k + y_l)` and, the `y` being distinct, `v_k = 0` for every `k` (this avoids residues, which are delicate in positive characteristic). Thus the kernel of `C` is trivial. QED. (In a field of characteristic other than 2 the hypothesis would read `x_i != -y_j`; in characteristic 2, `x_i + y_j = 0` iff `x_i = y_j`.)

**Proof of the claim.** Choose row indices `R` and column indices `Q` with `|R| = |Q| = k`. The submatrix `C[R, Q]` has entries `1/(x_i + y_j)` for `i in R`, `j in Q`, so it is itself a Cauchy matrix built from the sub-families `(x_i)_{i in R}` and `(y_j)_{j in Q}`. Its parameters are pairwise distinct among the x's, pairwise distinct among the y's, and no `x_i + y_j` is zero, because all eight values are distinct. By the Lemma `det C[R,Q] != 0` (the closed formula agrees: its numerator is a product of non-zero differences and its denominator a product of non-zero sums). This holds for all 69 square submatrices (16 of size 1, 36 of size 2, 16 of size 3, 1 of size 4). By the characterisation of MDS matrices (section 6 of DIFFUSION_ANALYSIS.md), the matrix is MDS and its differential and linear branch numbers are both 5. **No candidate rejection is needed, and no property is assumed beyond the distinctness of the eight elements.** For size 1 the claim is just "all entries non-zero", which holds because inverses are non-zero.

Note on `M^T`: the transpose of a Cauchy matrix is the Cauchy matrix with the roles of `x` and `y` swapped, so the linear branch number equals the differential one for the same reason.

## 6. Frozen external vectors (generated outside the implementation by an independent Python script)

Common: canonical DCLP length 2,505 bytes; input state = bytes `00..0F`; subkeys = bytes `00..7F` in encounter order (16 bytes per round).

**Vector A** (seed = 32 zero bytes)
- first HMAC block: `859255c37aa966a2b4ede256c2590c3a5286af49e4776c4a0e8543f177f2b005`
- canonical profile SHA-256: `181788eb3319b825bbd6824647b4b4e03d7e9b64ad0dbc5a77377b03f5e162cf`
- round order: `51234-51324-51243-51432-51423-51432-51234-51234`
- first mixing matrix: `13890a409c308862b8790f3490c0bd9b`
- final state: `35ce2ffd174834e5e2b98a08d13a6629`

**Vector B** (seed = bytes `00..1F`)
- first HMAC block: `ee2b81c96be176a2d9e0305b985c30f5d09fb659d8c8399d53a5140086bc5e5a`
- canonical profile SHA-256: `f7b64d67ecd0eaa720812314e39484adace8378be49b2d8ab6f351b54ac4691c`
- round order: `51342-51432-51342-51324-51324-51342-51324-51342`
- first mixing matrix: `5d93d5f93e94210a73cb1f4646102f73`
- final state: `d4dc2d1a9e1f80e5af21550edc38d3a0`

**Vector C** (seed = 32 bytes of `FF`)
- first HMAC block: `0a9a45c979340081a72d79c5f002a2e76c916f648d7853e63fdf00a7b7623319`
- canonical profile SHA-256: `c4905292b1bcea65e937dfac2835ba105f06338bc5bbbbef35a84aad75f0eaea`
- round order: `51423-51234-51342-51324-51243-51342-51324-51432`
- first mixing matrix: `bd4e84321639abe9aa69f2777bca30c1`
- final state: `8af72e84b87f4b0fa551b7d9aaf3f267`

"Round order" lists, for each round, the descriptor type codes of the five descriptors.

## 7. What V3 does and does not give

- Established mathematics: the Cauchy determinant, the MDS characterisation, affine equivalence of S-boxes (delta 4, nonlinearity 112, degree 7 are invariants of the affine-equivalence class of the AES S-box).
- Our reproducible engineering: a bounded, deterministic, byte-order-frozen construction; exact analysis code; independent oracle.
- Open: the quality of the whole 128-bit round layer (section 9 of DIFFUSION_ANALYSIS.md); effects of the profile space on structure; any security of the full cipher; the key schedule (out of scope).
