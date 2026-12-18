# M06 research proposal (proposal only; nothing implemented)

Status: for external review. Nothing in this document is a security claim.

## Motivation from M05
M05 showed that making the 4x4 mixing matrix MDS does not make the whole 128-bit linear layer MDS-like: in the sampled V3 profiles the exact byte-weight branch number of a full round layer was 4 (rarely 3), and the byte permutation and non-byte-aligned rotations are the cause (M05_RESEARCH_RESULTS.md section 7).

## Questions
1. **Layer-aware generation.** Can a bounded, deterministic V4 draw the permutation and the rotations so that the exact whole-layer branch number reaches 5 or more? Candidate approach: keep the Cauchy matrix, draw the permutation and rotations with a bounded filter on the exact support-rank search (cap 5), measure the acceptance rate before deciding, compare with structural constraints (for example byte-aligned rotations only, or a permutation that sends each column to four different columns). Any change is a new generator version with new vectors; V1, V2 and V3 stay frozen.
2. **Exact multi-round bounds.** Extend the two-round lemma: compute exact minimum numbers of active S-boxes over 3 and 4 rounds for a given profile by a support-level search (byte patterns, 2^16 per round) or a MILP/SAT model, and report them as bounds for that profile, never as security levels. Also decide whether the hull and the "dependency of active S-boxes across rounds" can be bounded soundly.
3. **Affine-layer absorption.** M04 observed that the affine matrices of V2/V3 S-boxes are GF(2)-linear and may be absorbable into adjacent linear layers; quantify how many structurally different ciphers the profile space really contains (equivalence classes of profiles) before claiming diversity.
4. **Key schedule (design only).** Specify requirements and threat model for a key schedule that supplies the 16-byte round keys of the 8 rounds; evaluate standard constructions (HKDF-style expansion) as the baseline, without inventing a new primitive.
5. **Integration boundary.** Define how the experimental cipher is kept strictly inside standard authenticated encryption (the container and AEAD stay responsible for confidentiality and integrity).

## Method
Exact arithmetic, independent Python oracle, an unseen holdout, mutation tests of the new analysis, raw CSV and JSON, as in M04 and M05. Cite only sources that were opened and checked.

## Out of scope
Any security proof or claim for the full cipher, file encryption, the container format, the frontend.
