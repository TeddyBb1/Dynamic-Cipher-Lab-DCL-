# Mathematical foundations of the DCL-128 transformations (M02)

Status: M02, experimental. This document states what is **proved** (by short arguments below) and what is only **observed** (by sampled tests). Reversibility is a structural property of each step; it says nothing about confidentiality. No security claim is made.

## 1. Setting

The state is a vector `s = (s[0], …, s[15])` in `B^16`, where `B = {0,…,255}` is the set of byte values. Word `w` is `s[4w..4w+3]` (little-endian: `s[4w]` is least significant) and column `c` is the same four bytes. Every transformation is a map `f : B^16 → B^16`. A map is *reversible* when it is a bijection; the inverse is then unique, and `f⁻¹(f(x)) = x` and `f(f⁻¹(x)) = x` both hold. Because `B^16` is finite, injectivity, surjectivity and bijectivity are equivalent; each implementation nevertheless gives an explicit inverse, and both identities are tested.

**Composition.** If `f₁,…,fₙ` are bijections then `F = fₙ ∘ … ∘ f₁` is a bijection and `F⁻¹ = f₁⁻¹ ∘ … ∘ fₙ⁻¹`. Proof: `F⁻¹(F(x)) = f₁⁻¹(…fₙ⁻¹(fₙ(…f₁(x)))…)`, and each innermost pair cancels from the middle outwards. The pipeline applies exactly this order: forward in profile order, inverse in reverse order. With several `XorRoundKey` steps, step `k` uses subkey `K[k]` in both directions, so each cancels against itself.

## 2. The five transformations

Complexities are per call on one 16-byte state; "extra memory" excludes the tables built once at construction.

### 2.1 SubstituteBytes (code 1)
- Domain = codomain = `B^16`. Parameter: `P : B → B`, a permutation of `B`, not the identity.
- Forward `s[i] ← P[s[i]]`. Inverse `s[i] ← Q[s[i]]` with `Q[P[x]] = x`.
- Bijective: acts independently on each coordinate by the bijection `P`; the product of bijections is a bijection. `Q` is well defined because `P` is a bijection, and is computed once.
- Time O(16). Extra memory 0 (tables: 2 x 256 bytes at construction).
- Limitation: table lookups are data-dependent memory accesses (not constant-time; accepted research non-goal). Bijectivity says nothing about nonlinearity or differential/linear properties.

### 2.2 PermuteBytes (code 2)
- Domain = codomain = `B^16`. Parameter: `p`, a permutation of `{0..15}`, not the identity.
- Forward `out[i] = in[p[i]]`. Inverse `out[j] = in[q[j]]` with `q[p[i]] = i`.
- Proof of the inverse: `out₂[j] = out[q[j]] = in[p[q[j]]] = in[j]`, since `p[q[j]] = j`. Equivalently, the inverse satisfies `out[p[i]] = in[i]` (specification 5.2).
- Time O(16). Extra memory 16 bytes of stack (the input copy that makes the in-place update safe).
- Direction matters: a permutation that is its own inverse (for example the reversal) cannot reveal a wrong convention, so the tests use a 3-cycle and single-position markers as well.

### 2.3 RotateWords32 (code 3)
- Domain = codomain = `B^16` read as four 32-bit little-endian words. Parameters `r[0..3] ∈ {0..31}`, not all zero.
- Forward `w ← (w << r) | (w >> (32 − r))` (left rotation). Inverse: right rotation by the same amount.
- Bijective: a rotation permutes the 32 bit positions of a word (`i ↦ i + r mod 32`); the inverse is `i ↦ i − r mod 32`.
- Time O(4). Extra memory 0.
- Limitation: pure bit permutation, linear over GF(2), no nonlinearity.

### 2.4 MixColumnsGf256 (code 4)
- Domain = codomain = `B^16` read as four columns in `GF(2^8)^4`. Parameter: `M ∈ GF(2^8)^{4x4}`, row-major (`M[4·row + col]`), invertible, not the identity.
- Field: `GF(2^8) = GF(2)[x]/(x^8 + x^4 + x^3 + x + 1)`, polynomial `0x11B`. Addition is XOR; multiplication is polynomial multiplication reduced modulo `0x11B`.
- Forward: per column, `x' = M·x`, i.e. `x'[r] = ⊕_k M[4r+k] · x[k]`. Inverse: the same with `M⁻¹`.
- Bijective: `M` invertible over a field gives `M⁻¹M = I`, and the columns are processed independently. `M⁻¹` is computed once by Gauss-Jordan elimination over the field; a zero pivot column means singular.
- Time: 16 field multiplications per column, 64 per call, each a short shift-and-add loop. Extra memory 0 (the column is cached in locals before writing).
- Limitation: **invertibility is not diffusion quality.** A diagonal matrix such as `diag(2,3,5,7)` is invertible and accepted, yet never mixes bytes of a column. Branch number, MDS property and similar criteria are research measurements (ADR-004), not validity rules.

### 2.5 XorRoundKey (code 5)
- Domain = codomain = `B^16`. External input: subkey `K ∈ B^16`.
- Forward = Inverse: `s ← s ⊕ K`. Bijective because `(s ⊕ K) ⊕ K = s`.
- Time O(16). Extra memory 0.
- Limitation: affine (a translation). A zero subkey is allowed by the type; it is the identity map in that case, which is a property of the key, not of the profile.

## 3. Proof versus observation

| Claim | Kind | Evidence |
| :--- | :--- | :--- |
| Each step is a bijection and the stated inverse is correct | Proved (arguments above) | Reviewed independently; also checked exhaustively where the domain is small (all 256 byte values at all 16 positions; all 32 rotation amounts at all 4 words and all 32 bits; all 128 key bits) |
| `GF(2^8)` multiplication is correct | Verified exhaustively | All 65,536 products compared with an oracle that uses a different algorithm; the 255 inverses; FIPS-197 reference products |
| Matrix inverse is correct for the tested matrices | Checked | `M·M⁻¹ = M⁻¹·M = I` for eight chosen matrices with an oracle matrix product |
| Round trip on arbitrary states | Sampled | 10,000 seeded random states plus 134 edge states per configuration (22 configurations), and 100,000 per configuration in a stress test. A sample is evidence, not proof |
| Zero allocations, thread safety | Observed | Allocation counter and concurrent comparison tests; not proofs |
| Composition is reversible | Proved (section 1) | Pipeline tests with non-commuting steps |

## 4. What this does not show

Reversibility holds for any bijection, including the identity. Nothing here measures nonlinearity, diffusion, differential or linear resistance, key recovery cost or randomness. The external reference vector (see VERIFICATION_METHODOLOGY.md) confirms the semantics of the five steps for one profile and one synthetic subkey; it is not an encryption test vector.
