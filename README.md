<picture><img src="assets/anatomy-hero.svg" alt="DCL — Dynamic Cipher Lab. The anatomy of a cipher." width="100%"></picture>

[The experiment](#the-experiment) / [Research platform](#research-platform) / [Engineering](#engineering) / [Contributors](#contributors) / [Research status](#research-status)

# The cipher is part of the experiment.

Dynamic Cipher Lab explores **reproducible, dynamically generated cipher instances** for file encryption. Rather than varying only a key, the project investigates how a parameterized family of reversible transformations can be generated, executed and studied.

> [!IMPORTANT]
> Academic research prototype. The experimental cipher family is not independently security-audited and must not be used to protect sensitive data.

## The experiment

<img src="assets/anatomy-profiles.svg" alt="Three illustrative permutations of the same input, showing different reversible profiles" width="100%">

A fresh seed drives deterministic profile generation. The resulting profile defines a bounded sequence of reversible operations. Decryption reconstructs the profile and executes the inverse sequence. Different seeds need not produce distinct profiles.

**Generate → Transform → Reconstruct → Measure**

The illustration above demonstrates the idea using actual bijections on twelve positions; it is not output from the DCL engine or evidence of cryptographic strength.

## Research platform

| Workspace | Research capability |
| :--- | :--- |
| Cipher Studio | Encrypt, decrypt and inspect generated profiles |
| Cipher Vault | Manage encrypted file records |
| Analysis Lab | Explore entropy, distributions and avalanche behavior |
| Benchmark Arena | Compare against AES-256-GCM and ChaCha20-Poly1305 |
| Experiment Archive | Preserve configurations and reproducible results |

All five workspaces are planned. The goal is to make the cipher observable rather than treating it as a black box.

## Engineering

<img src="assets/anatomy-architecture.svg" alt="Conceptual architecture: interface, application, engine and persistence" width="100%">

C# · ASP.NET Core MVC · Entity Framework Core · PostgreSQL · Docker

The target design is a modular monolith with thin controllers, dependency injection, SOLID principles and replaceable components. See [technical design](docs/TECHNICAL-DESIGN.md) for the proposed cipher, container and security boundaries.

## Contributors

| | Workstream | Development branch |
| :--- | :--- | :--- |
| 01 | Cryptographic Engine | [Generator, transformations, file format](https://github.com/TeddyBb1/Dynamic-Cipher-Lab-DCL-/tree/member-1/cryptographic-engine) |
| 02 | Backend & Database | [MVC, services, persistence, CRUD](https://github.com/TeddyBb1/Dynamic-Cipher-Lab-DCL-/tree/member-2/backend-database) |
| 03 | Frontend & UX | [Interface, dashboard, visualization](https://github.com/TeddyBb1/Dynamic-Cipher-Lab-DCL-/tree/member-3/frontend-ux) |
| 04 | Cryptanalysis & DevOps | [Reference ciphers, experiments, CI](https://github.com/TeddyBb1/Dynamic-Cipher-Lab-DCL-/tree/member-4/cryptanalysis-devops) |

Four workstreams. One research platform. Integration is intended through reviewed pull requests into `main`.

## Research status

The public repository currently documents the design; implementation and measured results are not yet published here.

| Measurement | Acceptance target |
| :--- | :--- |
| Correctness | Byte-for-byte recovery |
| Diffusion | Controlled single-bit avalanche measurements |
| Statistics | Shannon entropy and byte-frequency histograms |
| Performance | Reproducible runtime, throughput and memory measurements |
| Integrity | Reject modified authenticated containers |

High entropy and avalanche scores do not prove security. See the [research protocol and roadmap](docs/RESEARCH.md) for methodology and planned milestones.

---

**CIPHERFORGE / DYNAMIC CIPHER LAB**  
POLITEHNICA Bucharest · Faculty of Industrial Engineering and Robotics  
Software Engineering II (IS2) · 2026–2027

*Research first. Claims second.*
