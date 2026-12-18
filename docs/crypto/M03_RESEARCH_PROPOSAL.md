# M03 research proposal: deterministic profile generation (historical proposal; implemented as generator V1, see GENERATOR_V1_SPECIFICATION.md)

## Goal
Define a deterministic generator `G(version, seed) → CipherProfile` so that the same public 32-byte seed always yields the same valid profile, while the profile stays explicit data (ADR-003): decryption never runs `G`.

## Uniqueness terminology (audit D-07)
Distinct seeds do **not** mathematically guarantee distinct profiles, nor different effective transformation functions. Five notions are kept apart:
1. *Seed uniqueness*: two seeds differ as byte strings.
2. *Canonical serialized profile uniqueness*: the DCLP encodings differ. The seed is part of the encoding, so a fingerprint difference alone does not show a different transformation structure.
3. *Transformation parameter diversity*: the descriptor parameters (tables, permutations, rotations, matrices) differ, ignoring seed and provenance.
4. *Structural order diversity*: the sequence of transformation types differs.
5. *Effective transformation diversity*: the resulting functions on the 16-byte state differ. This can only be sampled, never inferred from 1 to 4.

## Research questions
1. Which byte stream turns a seed into reproducible random choices across platforms and .NET versions (the security model proposes HKDF-Expand-SHA256 with a fixed label and counter)?
2. How are uniform permutations of 0..255 and 0..15, non-identity, invertible 4x4 matrices over GF(2^8) and rotation vectors sampled without bias, and how many bits does each consume?
3. How many rounds, which transformation order and which mandatory elements (at least one `XorRoundKey`; a nonlinear and a linear layer?) should the generator emit, and are fixed layouts (control) preferable to fully random layouts?
4. Does acceptance filtering (rejecting weak tables or matrices) improve measured quality enough to justify the bias it introduces?

## Mathematical constraints
- Permutations: `256!` and `16!` candidates; identity excluded (probability 1/256! and 1/16!, effectively irrelevant but must be handled).
- Invertible matrices: `|GL(4, GF(2^8))| = ∏_{i=0}^{3}(2^{32} − 2^{8i})`, about 0.996 of all `2^{128}` matrices; rejection sampling is cheap, identity excluded.
- Rotations: 32^4 − 1 vectors; many give equivalent weak structure (for example all multiples of 8).
- Profile limits: 1..32 rounds, 1..8 transformations per round, at most 66,121 valid encoded bytes (ADR-017).

## Potential sources of bias
- Modulo reduction of random bytes (use rejection sampling). Fisher-Yates driven by a biased index function. Rejecting the identity or filtering by quality changes the distribution; record it. A seed with structure (all zero) must not produce degenerate profiles. Platform-dependent `System.Random` must not be used.

## Validation requirements
Every generated profile passes `ProfileValidator`, round-trips through DCLP v1 with a stable fingerprint, and builds an `ExperimentalTransformationPipeline` that passes the reversibility harness. Frozen golden profiles per generator version. Statistical evaluation of the generated distributions (uniformity of permutation positions, matrix and rotation statistics) is deferred and coordinated with Member 4.

## Reproducibility requirements
Specified byte stream and sampling algorithms written down before coding; no use of time, process, culture or hardware randomness; same output on Windows and Linux; a released generator version is frozen forever (a change means a new version number); record seeds, versions and fingerprints in every experiment.

## Experimental limitations
Reversibility and validity do not measure cryptographic quality. Sampled distributions cannot prove uniformity. No claim of security is possible from generation alone. Quality metrics (differential, linear, avalanche) belong to later milestones and are not part of M03's acceptance.

## Control configurations
(1) Manual profiles (generator version 0) such as the AES-like golden profile, as a fixed reference. (2) A fixed layout with only the parameters generated. (3) The identity-ish minimal profile (one `XorRoundKey`) as a floor. (4) A linear-only layout (no substitution) as an ablation, per RESEARCH_ROADMAP.md.
