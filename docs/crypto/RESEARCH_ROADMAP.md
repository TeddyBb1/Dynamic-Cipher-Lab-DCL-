# DCL-128 research roadmap

Status: living document, written at the end of M01 · Date: 2026-12-17

> Dynamic Cipher Lab (DCL) is an academic research project. DCL-128 is an experimental, unaudited cipher family. This roadmap plans experiments. It claims no security, no novelty and no advantage over AES or ChaCha20.

Related documents: [ARCHITECTURE.md](ARCHITECTURE.md) (M01 design), [DECISIONS.md](DECISIONS.md) (ADRs), [SECURITY_MODEL.md](SECURITY_MODEL.md) (security boundaries), [DCL128_SPECIFICATION.md](DCL128_SPECIFICATION.md) (draft specification), [RESEARCH_REFERENCES.md](RESEARCH_REFERENCES.md) (sources), [INTEGRATION_CONTRACT.md](INTEGRATION_CONTRACT.md) (what other team members can use).

> Milestone numbering: this roadmap is the numbering to use from now on. ARCHITECTURE.md and DECISIONS.md were written earlier with a coarser plan (for example "M02" there covers transformations, generator, pipeline and key derivation, and "M03" covers AEAD and the container). Their M02/M03 labels map onto M02 to M08 below. Align those documents when the next milestone changes them.

## 1. Research question

Can a generator produce a fresh, validated, reversible 128-bit block transformation (a "profile") for every file, and how do the generated instances behave when measured under controlled, reproducible tests?

The question is about behaviour and structure, not about replacing standard cryptography. Protected mode, when built, relies on a standard AEAD for every security property ([SECURITY_MODEL.md](SECURITY_MODEL.md) section 1).

## 2. Milestones

```mermaid
flowchart LR
    M01[M01 Foundation<br/>DONE] --> M02[M02 Reversible<br/>transformation engine]
    M02 --> M03[M03 Dynamic profile<br/>generation]
    M02 --> M04[M04 Nonlinear<br/>transformation research]
    M02 --> M05[M05 Controlled<br/>diffusion]
    M03 --> M06[M06 DCL-128 engine]
    M04 --> M06
    M05 --> M06
    M06 --> M07[M07 Key management and<br/>authenticated encryption]
    M07 --> M08[M08 .dcl container]
    M06 --> M09[M09 Experimental<br/>validation]
    M08 --> M09
    M09 --> M10[M10 Performance]
    M08 --> M11[M11 Integration]
    M10 --> M11
    M11 --> M12[M12 Final review]
    classDef done fill:#103c3b,stroke:#64f5d5,color:#e7fff8
    class M01 done
```

| Id | Milestone | Status | Deliverable | Exit criterion |
| :--- | :--- | :--- | :--- | :--- |
| M01 | Foundation | Done | `DCL.Cryptography` library: profile domain model, transformation catalogue v1, validator, canonical profile encoding DCLP v1 with fingerprint, `IReversibleTransformation` contract, reversibility test harness, DI registration, architecture, ADRs and security model | Library builds and its tests pass (see [INTEGRATION_CONTRACT.md](INTEGRATION_CONTRACT.md) section 7). No cipher exists. |
| M02 | Reversible transformation engine | Delivered (M02_REPORT.md) | One implementation of `IReversibleTransformation` per catalogue type (the five codes of catalogue v1), applied in profile order | Each implementation passes the reversibility harness; `Inverse(Forward(x)) = x` holds on all sampled states; known-answer vectors frozen |
| M03 | Dynamic profile generation | Delivered (M03_REPORT.md) | Versioned deterministic generator: `(generator version, seed)` to a valid profile | Same version and seed give the same fingerprint on every platform; every output passes the validator; golden vectors frozen; collision census run (H4) |
| M04 | Nonlinear transformation research | Delivered (M04_REPORT.md) | Study of byte substitution tables: generation, filtering, measurement | H1 answered with data; a documented decision on how substitution tables are generated and accepted |
| M05 | Controlled diffusion | Delivered (M05_REPORT.md) | Study of linear mixing and byte permutation: structure, branch number, active-structure counts | H2 and H3 answered with data; a documented decision on the diffusion layer and its acceptance threshold |
| M06 | DCL-128 engine (**renumbered**: the milestone named M06 in practice became layer-aware generation, multi-round bounds and key schedule research, see M06_REPORT.md; the engine moves to a later milestone, see INTEGRATION_CONTRACT.md) | Delivered as research (M06_REPORT.md); the engine was delivered in M07 | Experimental engine that composes rounds from a profile and a transform subkey; encrypt and decrypt of data with a defined padding and mode | Round-trip of arbitrary byte inputs up to the plaintext cap; specification section 6 items closed |
| M07 | Key management and authenticated encryption | Delivered (M07_REPORT.md) | Subkey derivation (HKDF-SHA256 labels in SECURITY_MODEL.md), AES-256-GCM and ChaCha20-Poly1305 wrappers, key handling and zeroization rules | Tag check precedes any DCL-128 inverse; wrong key, modified header and modified ciphertext are all rejected; Protected mode stays sound if DCL-128 were the identity |
| M08 | `.dcl` container | Delivered (M08_REPORT.md) | Binary container specification and reader/writer; bounded parsing; metadata in the AAD | Specification published; malformed-input and prefix/bit-flip sweeps pass; one uniform decryption-failure outcome |
| M09 | Experimental validation | Delivered (M09_REPORT.md) | Analysis pipeline for the criteria in section 4, run on keyed profiles; H4, H5, H6 | Reproducible report with environment, seeds and raw results; limitations stated |
| M10 | Performance | Delivered (M10_REPORT.md) | Throughput and latency measurements against AES-256-GCM and, where supported, ChaCha20-Poly1305 | Report states hardware, runtime, sizes, repetitions and measurement scope; no security conclusion drawn from speed |
| M11 | Integration | Delivered (M11_INTEGRATION_REPORT.md): local web app, no persistence (none was required) | Adapters that connect the library to the web application, persistence and benchmark runner | Application encrypts, stores and decrypts through the adapters; the library still references no DCL project |
| M12 | Final review | Planned | Independent review of code, specification, security model and findings; consolidated limitations | All claims in the final report trace to a measurement or to a cited source; open issues listed |

Order is a plan, not a commitment. M04 and M05 may run in parallel with M03. A milestone ends only when its exit criterion is met with evidence.

## 3. Hypotheses

Hypotheses come from the verified research notes. Each is a question to test, not a belief. A failed hypothesis is a result. Source numbers refer to [RESEARCH_REFERENCES.md](RESEARCH_REFERENCES.md).

| Id | Hypothesis | Test | Milestone | Falsified if |
| :--- | :--- | :--- | :--- | :--- |
| H1 | Uniformly random 8-bit permutations are poor S-boxes. Filtering by maximum DDT entry at most 8 and a linear-approximation (LAT) threshold yields usable tables at an affordable acceptance rate and cost. | Generate many random permutations; compute DDT maximum, LAT maximum, nonlinearity, algebraic degree; measure acceptance rate and time per accepted table | M04 | Random tables already meet the thresholds routinely (filtering is unnecessary), or acceptance is so low that per-file generation is impractical |
| H2 | Fixed MDS-style diffusion with random S-boxes gives better worst-case active-S-box counts than randomly generated linear layers. | Compare minimum active S-box counts over reduced-round trails for both designs | M05 | Random linear layers match or beat the fixed layer under the same measure |
| H3 | Measuring the branch number of each generated linear layer and rejecting those below a threshold removes the weakest layers at an acceptable rejection rate. | Compute branch number for generated 4x4 GF(2^8) matrices and byte permutations; report the distribution and rejection rate | M05 | Branch number is almost always already at the maximum, or rejection makes generation impractical |
| H4 | Profile variety creates classes of weak profiles, as key-dependent tables did for Blowfish (source 3). | Census over many seeds: fingerprint collisions, fixed points, short cycles, degenerate tables and matrices | M03, M09 | No weak class or collision appears in the sampled seeds (this does not prove absence) |
| H5 | Reduced-round active-S-box trail bounds can be computed for generated profiles and separate good profiles from bad ones. | Bound the minimum number of active substitutions over 1 to a few rounds for sampled profiles | M09 | Bounds are uninformative (all profiles equal) or cannot be computed at feasible cost |
| H6 | Statistical distinguisher tests (avalanche, bit-bias, distribution) catch only gross implementation bugs, not subtle structural weakness. | Run the tests on deliberately weakened profiles (manual profiles, `GeneratorVersion = 0`) and on generated ones; check which weaknesses go undetected | M09 | Statistical tests separate every deliberately weakened profile from generated ones |

## 4. Evaluation criteria

The criteria are separate on purpose. Passing one says nothing about another. Reports must list the criteria one by one and must not merge them into a single score.

| Criterion | Question | Evidence | What a pass does not show |
| :--- | :--- | :--- | :--- |
| Mathematical correctness | Does each transformation implement exactly the semantics in the specification (GF(2^8) arithmetic with polynomial 0x11B, rotation direction, byte order)? | Known-answer vectors; independent reference implementation in a second language; GF(2^8) identities | That the construction is strong |
| Reversibility | Is `Inverse(Forward(x)) = x` and `Forward(Inverse(x)) = x` for every state, for every transformation and for whole profiles? | Proof obligation per type (bijection argument in the specification); sampled tests with the harness; exhaustive tests where feasible (for example all 256 byte values, all 65,536 values of a 16-bit sub-state) | Anything about diffusion or resistance to attack; sampled tests are evidence, not proof |
| Structural diffusion | How far does a one-byte or one-bit difference spread in the structure, independent of data? | Branch number of linear layers; active-S-box counts per round; byte-dependency matrices | Statistical behaviour of actual outputs |
| Statistical behaviour | Do outputs look random under the chosen tests? | Avalanche (changed output bits after a one-bit input change), per-output-bit flip probability, byte-histogram and entropy measures, with confidence intervals | Cryptographic security. A mean near 64 changed bits of 128 says nothing about per-bit bias or about structured attacks. NIST SP 800-22 is a random-number test suite, not a cipher-strength test. |
| Performance | How fast and how memory-hungry is the implementation? | Throughput, latency, memory, with hardware, runtime, sizes, repetitions and warm-up recorded | Security or suitability. Table-lookup code is not constant-time. |
| Cryptographic security | Is there an attack better than the generic one? | Independent cryptanalysis | Nothing in this project produces this evidence by itself. No security claim is made at any milestone unless external review supports it. |

Rules for reporting:

- Unkeyed measurements are labelled unkeyed. Keyed measurements record how the subkeys were produced.
- Experimental output is never called "encrypted" in the confidentiality sense ([SECURITY_MODEL.md](SECURITY_MODEL.md) section 1).
- A hypothesis result states sample size, seeds and the exact threshold used.

## 5. Reproducibility requirements

Every experiment must be rerunnable by a person who did not run it.

| Requirement | Meaning |
| :--- | :--- |
| Recorded inputs | Generator version, seed (or the seed list and the stream that produced it), profile fingerprint, key or the synthetic key rule, input data or its generation rule |
| Deterministic randomness | Experiment randomness comes from a specified, seeded stream, not from `System.Random` or the clock. Security-relevant values in the product still come from `RandomNumberGenerator`. |
| Frozen code version | The commit or build identifier, the .NET SDK and runtime versions |
| Environment record | OS, CPU model, core count, memory; for performance runs also power mode and background load |
| Raw results kept | Raw per-sample data stored next to the summary; summaries are computed by a script that is kept |
| Statistics stated | Sample size, estimator and confidence interval or test used; no result reported without a sample size |
| Independent check | Mathematical primitives (GF(2^8) multiplication, matrix inversion, DDT/LAT) are checked against a second implementation before results are trusted |
| Negative results kept | Failed hypotheses and rejected designs are recorded with the data |
| No hidden filtering | Any accept/reject filter applied to generated material is part of the experiment description, with its rejection rate |

## 6. Preliminary observations (externally supplied)

> Status: unkeyed, externally supplied, not reproduced by this project. They are not a security proof and are not a result of DCL.

Observations were supplied from outside the project from experiments written in Python on 16-byte blocks. They used 128,000 single-bit comparisons per configuration, and 516,000 inverses were reported as verified.

| Configuration | Average changed bits (of 128) |
| :--- | :--- |
| Independent random pairing | 44.30 |
| Controlled dynamic grouping | 64.18 |
| Fixed controlled grouping | 64.22 |
| Linear controlled grouping, no nonlinear substitution | 22.00 |

What they suggest, if they hold: the tested constructions were invertible on the inputs checked, and the grouping strategies reached an average near 64, the expected value for an ideal random permutation, while the linear variant did not.

What they do not show:

- Security of any kind. They are unkeyed and measure only a single-bit diffusion average.
- Resistance to differential, linear, algebraic, related-key or slide attacks, or the absence of distinguishers.
- That the C# implementation behaves the same.
- Any advantage over AES or ChaCha20.

Plan: M05 and M09 attempt to reproduce them with the DCL implementation and keyed profiles. Until a reproduction exists, they must not be cited as a DCL result. See [SECURITY_MODEL.md](SECURITY_MODEL.md) section 11.

## 7. Risks to the research

| Risk | Effect | Mitigation |
| :--- | :--- | :--- |
| Generated family has weak profiles (H4) | Some files get a poor instance | Census in M03 and M09; acceptance filters from M04 and M05; document what remains |
| Statistical tests pass while structure is weak (H6) | False confidence | Report structural criteria separately; test deliberately weakened profiles |
| Per-file generation and validation cost too much for small files | Poor performance on small inputs | Measure in M10; report as a limitation |
| Hidden structure is recoverable from outputs (source 4) | Design assumptions fail | The profile is assumed public; no argument may depend on its secrecy |
| Novelty is overclaimed | Misleading report | The novelty question is open; see [RESEARCH_REFERENCES.md](RESEARCH_REFERENCES.md) section 3. No novelty claim is made. |
| Custom cipher mistaken for a replacement of standard AEAD | Misuse | Protected mode wraps a standard AEAD; Experimental mode is labelled unprotected |
