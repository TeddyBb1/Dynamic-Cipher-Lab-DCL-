# Verification methodology (M02)

## 1. Levels of evidence

1. **Proof** (by hand, in MATHEMATICAL_FOUNDATIONS.md): bijectivity, inverse formulas, composition.
2. **Exhaustive check**: the whole domain is enumerated (65,536 field products, 255 field inverses, 256 byte values x 16 positions, 32 rotation amounts x 4 words x 32 bits, 128 key bits).
3. **Independent oracle**: a second implementation written from the definition with a different algorithm (`tests/.../Transformations/Oracles.cs`: carry-less multiply with top-down reduction, brute-force inverse, scatter-style permutation inverse, 64-bit rotation without `BitOperations`, its own matrix product and rank test, a literal FIPS-197 S-box). Oracles never call production arithmetic.
4. **External reference vector**: five intermediate states computed outside this project (section 4 below).
5. **Sampled property tests**: seeded `System.Random`, reported with seed and index on failure. Evidence, not proof.
6. **Mutation testing**: representative mistakes injected into an isolated copy; the suite must fail.

## 2. Extended reversibility harness

`ReversibilityHarness.AssertContract(t, seed)` checks: forward determinism; `Inverse(Forward(x)) = x` and `Forward(Inverse(x)) = x` on 134 edge states and 10,000 random states; rejection of lengths 0, 15, 17, 32 **without mutating the buffer**; zero managed allocations in steady state; and concurrent use of one shared instance.

- **Allocation**: 5,000 warm-up iterations (JIT, tiering), then `GC.GetAllocatedBytesForCurrentThread()` is read around 5,000 Forward+Inverse iterations on a pre-built buffer; the expected delta is exactly 0. The setup and the exceptional paths are outside the measured region. No timing is used.
- **Concurrency**: 8 threads start together at a barrier; each runs 2,000 deterministic inputs on its own buffer through the one shared instance and compares every result with the sequentially precomputed result. Failures name the seed, thread, index and input.
- **Self-test**: intentionally defective doubles (state mutated before rejection, a per-call heap allocation, a shared static scratch buffer, a stateful counter, plus the M01 doubles) must make the harness fail.

## 3. Test layout

Framework test cases (xUnit) are counted separately from internal iterations. Internal iterations (samples, round trips) are reported in M02_REPORT.md and are not presented as test cases.

## 4. External reference vector

Starting state `000102030405060708090a0b0c0d0e0f`, subkey `f0f1…feff`, profile `GoldenVectors.Vector2` (parameters are read from the profile, not retyped). Each of the five states is asserted individually, then each step is inverted from the next state and compared, and the full pipeline is run both ways. The expected values were not edited to match the code. A separate reviewer derived them again from first principles in Python (S-box from the field inverse and affine map) and obtained the same five states.

## 5. Mutation testing

The script copies the repository (without `bin`, `obj`, `.git`) to a temporary directory, applies one source mutation at a time, runs the complete suite and restores the file. The original tree is never changed. A mutation counts as killed only when the suite actually ran and reported failures. Mutations: rotation direction, little-endian read, permutation direction (forward and inverse), pipeline order, subkey index, removed validation (four kinds), matrix transposition, wrong inverse matrix and inverse table, 15-byte XOR, missing zeroization, wrong field polynomial, missing or late length check, per-call heap allocation, shared static scratch buffer, loosened rotation bound.

## 6. How to reproduce

```text
pwsh scripts/test-crypto.ps1          # restore, Release build, full suite
```

## 7. Limits of this evidence

Sampling cannot prove properties of a 2^128 domain; the structural proofs carry that weight. Allocation and concurrency tests are observations on one runtime. No statistical or cryptanalytic evaluation is part of M02.
