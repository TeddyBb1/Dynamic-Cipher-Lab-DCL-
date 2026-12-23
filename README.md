<div align="center">

<img src="assets/dcl-hero.png" alt="Dynamic Cipher Lab — One file. One cipher." width="100%" />

<br />

[![Stage: Research](https://img.shields.io/badge/STAGE-RESEARCH-64F5D5?style=for-the-badge&labelColor=101923)](#roadmap)
[![Engine: Experimental](https://img.shields.io/badge/ENGINE-EXPERIMENTAL-9C7AFF?style=for-the-badge&labelColor=101923)](#the-engine)
[![Architecture: MVC](https://img.shields.io/badge/ARCHITECTURE-MVC-8DA9BE?style=for-the-badge&labelColor=101923)](#architecture)

[The engine](#the-engine) &nbsp; / &nbsp; [The lab](#the-lab) &nbsp; / &nbsp; [Architecture](#architecture) &nbsp; / &nbsp; [Roadmap](#roadmap)

</div>

# What if the cipher itself changed?

Traditional encryption uses a defined algorithm with changing keys and parameters. **Dynamic Cipher Lab explores a different design space: generating a new, reproducible cipher instance for every file-encryption operation.**

The ambition is not to replace established cryptography. It is to turn the cipher into something we can generate, visualize, analyze, and challenge — inside a controlled experimental laboratory.

<div align="center">
<img src="assets/cipher-flow.gif" width="100%" alt="Concept animation showing three files processed through different generated transformation profiles" />
<br />
<sub>Concept simulation · Illustrative profiles, not live cryptographic output.</sub>
</div>

## The engine

Every encryption operation is designed to instantiate a profile from a fresh random seed. The same input file can therefore receive different profiles on successive encryptions. A versioned generator and its reconstruction parameters make the profile reproducible during decryption.

| `01` — GENERATE | `02` — TRANSFORM | `03` — RECONSTRUCT |
| :--- | :--- | :--- |
| Fresh seed. Validated cipher profile. | Reversible stages and derived key material. | Rebuild the profile and execute its inverse. |

```mermaid
flowchart LR
    F[File] --> G[Generate profile]
    S[Seed] --> G
    G --> T[Apply transforms]
    K[Key] --> T
    T --> C[Experimental output]
    C --> A[Optional standard AEAD]
    A --> D[Versioned .dcl container]
    classDef mint fill:#103c3b,stroke:#64f5d5,color:#e7fff8
    classDef purple fill:#282044,stroke:#9c7aff,color:#f1eaff
    class G,T mint
    class A,D purple
```

The experimental engine is a **parameterized family of cipher instances**, not a generator of independently security-proven algorithms. Distinct seeds do not mathematically guarantee distinct profiles. The research question is how these instances behave under controlled tests.

<details>
<summary><b>Inside a cipher instance — proposed technical design</b></summary>
<br />

| Component | Responsibility |
| :--- | :--- |
| Seed | Fresh input to deterministic profile generation |
| Substitution | Bijective byte maps with defined inverses |
| Permutation | Reversible positional rearrangement |
| Rotation and mixing | Reversible bit-level operations |
| Round configuration | Bounded and validated transformation sequences |
| Key derivation | Versioned, standard key-derivation primitives where needed |
| Reconstruction | Version and parameters required to recover the profile |

The generator must emit only valid, invertible profiles. Decryption applies inverse operations in reverse order. Profiles and inputs are bounded; the engine does not generate or execute arbitrary source code.

</details>

<details>
<summary><b>The .dcl container — format version 1</b></summary>
<br />

```text
┌──────────────────────────────────────────────┐
│ HEADER, 96 BYTES, FULLY AUTHENTICATED        │
│ magic DCLC · versions · mode · algorithm     │
│ salt · nonce · public profile seed · length  │
├──────────────────────────────────────────────┤
│ CIPHERTEXT                                   │
├──────────────────────────────────────────────┤
│ AUTHENTICATION TAG, 16 BYTES                 │
└──────────────────────────────────────────────┘
```

The default mode is standard authenticated encryption only (AES-256-GCM or ChaCha20-Poly1305). The experimental mode places the DCL-128 layer inside the same authenticated encryption; it adds no security. No key, password or file name is stored, and authentication must succeed before the experimental inverse runs. Files up to 64 MiB. See the [specification](docs/crypto/DCL_CONTAINER_SPECIFICATION.md) and the [command line guide](docs/crypto/CLI_GUIDE.md).

</details>

## The lab

A web-based research environment designed to make cryptographic behavior observable, measurable and reproducible.

<table>
<tr>
<td width="50%" valign="top">
<h3>01 / Cipher Studio</h3>
Encrypt and decrypt files, inspect generated profiles, and explore the transformation pipeline.
</td>
<td width="50%" valign="top">
<h3>02 / Cipher Vault</h3>
Create, retrieve, rename, organize and delete encrypted file records through the web interface.
</td>
</tr>
<tr>
<td valign="top">
<h3>03 / Analysis Lab</h3>
Visualize byte distributions, Shannon entropy, avalanche behavior and round-trip correctness.
</td>
<td valign="top">
<h3>04 / Benchmark Arena</h3>
Measure runtime and throughput against AES-256-GCM and, where supported, ChaCha20-Poly1305.
</td>
</tr>
<tr>
<td colspan="2" valign="top">
<h3>05 / Experiment Archive</h3>
Save, edit, rerun and remove experiment configurations. Record the environment and preserve reproducible results.
</td>
</tr>
</table>

*All modules above are planned capabilities.*

### Measure everything. Assume nothing.

| Experiment | Observable result |
| :--- | :--- |
| Round-trip | Byte-for-byte recovery of the original file |
| Avalanche | Output bits changed after a controlled one-bit input change |
| Entropy | Estimated Shannon entropy in bits per byte |
| Distribution | Histogram of all 256 possible byte values |
| Performance | Encryption/decryption time, throughput, memory usage |
| Integrity | Rejection of modified authenticated containers in protected mode |

Avalanche tests hold the seed, key and other relevant parameters constant while changing only the selected bit. Performance reports will record hardware, runtime, file size, repetitions and measurement scope. Authenticated and unauthenticated modes will be distinguished rather than treated as equivalent security constructions.

> [!NOTE]
> No benchmark results have been published yet. High entropy and avalanche scores do not establish cryptographic security.

## Architecture

<div align="center">

![C Sharp](https://img.shields.io/badge/C%23-512BD4?style=flat-square&logo=dotnet&logoColor=white)
![ASP.NET Core MVC](https://img.shields.io/badge/ASP.NET_Core-MVC-512BD4?style=flat-square)
![EF Core](https://img.shields.io/badge/EF_Core-512BD4?style=flat-square)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-4169E1?style=flat-square&logo=postgresql&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-2496ED?style=flat-square&logo=docker&logoColor=white)

**Modular monolith. Thin controllers. Replaceable components.**

</div>

```mermaid
flowchart TB
    UI[Razor views / MVC] --> C[Thin controllers]
    C --> DTO[DTOs and view models]
    C --> S[Application service interfaces]
    S --> A[Application services]
    A --> E[Cipher and analysis interfaces]
    E --> D[Dynamic engine]
    E --> STD[Standard AEAD adapters]
    E --> B[Benchmark engine]
    A --> P[Persistence interfaces]
    P --> EF[EF Core DbContext]
    EF --> DB[(PostgreSQL)]
    P --> FS[(Encrypted file storage)]
    classDef mint fill:#103c3b,stroke:#64f5d5,color:#e7fff8
    classDef purple fill:#282044,stroke:#9c7aff,color:#f1eaff
    class D,STD,B mint
    class S,E,P purple
```

| SOLID | Planned engineering decision |
| :--- | :--- |
| **S** — Single Responsibility | Separate generation, execution, containers, analysis and persistence. |
| **O** — Open/Closed | Register new strategies without rewriting controllers. |
| **L** — Liskov Substitution | Implementations honor their contracts; authenticated and experimental capabilities are distinct. |
| **I** — Interface Segregation | Focused interfaces for transforms, AEAD, experiments and storage. |
| **D** — Dependency Inversion | Services depend on abstractions, composed through .NET dependency injection. |

Patterns: Strategy · Factory · Repository · Dependency Injection.

<details>
<summary><b>Planned repository layout</b></summary>
<br />

```text
dynamic-cipher-lab/
├── src/
│   ├── DCL.Web/             # MVC, views, DTOs and DI
│   ├── DCL.Application/     # Use cases and contracts
│   ├── DCL.Domain/          # Cipher profiles and models
│   └── DCL.Infrastructure/  # Cryptography, EF Core, storage
├── tests/
│   ├── DCL.UnitTests/
│   └── DCL.IntegrationTests/
├── docs/                    # Specifications and research notes
├── scripts/                 # Docker lifecycle scripts
├── assets/                  # Repository visuals
├── Dockerfile
├── compose.yaml
├── .env.example
└── README.md
```

Target structure only. Runtime setup instructions will be published after the runnable scaffold exists.

</details>

## Security boundaries

> [!WARNING]
> DCL is an academic research prototype. Its custom cipher family is not independently cryptanalyzed or security-audited. Do not use it to protect sensitive or production data.

Two modes are planned: **Experimental**, for non-sensitive research datasets, and **Protected**, which wraps the experimental output in standard authenticated encryption. Any confidentiality and integrity guarantees of the latter depend on the standard primitive and its correct implementation, not on the custom transformations. Neither mode is production-ready.

The design will be public. Security cannot depend on hiding the generator. Priorities include secure randomness, standard key derivation, nonce uniqueness, authenticated metadata, authentication before decoding, bounded parsing, file-size limits and avoiding storage or logging of plaintext secrets.

## Roadmap

| Phase | Deliverable | Status |
| :--- | :--- | :--- |
| `00` | Architecture, cipher contract, container specification | Design |
| `01` | Deterministic generator and reversible pipeline | Planned |
| `02` | MVC application, PostgreSQL and CRUD workflows | Planned |
| `03` | Analysis Lab and reference benchmarks | Planned |
| `04` | Correctness, malformed-input and integration testing | Planned |
| `05` | Docker Compose and deployment scripts | Planned |
| `06` | Reproducible experiments, limitations and findings | Planned |

<details>
<summary><b>Acceptance criteria and academic context</b></summary>
<br />

- [ ] Recover supported files byte-for-byte.
- [ ] Generate fresh, reproducible profiles per encryption operation.
- [ ] Reject malformed profiles and corrupted protected containers.
- [ ] Demonstrate complete CRUD workflows through the UI.
- [ ] Produce reproducible analysis and benchmark reports.
- [ ] Run the application and database through Docker Compose.
- [ ] Document the cipher specification, model and limitations.

Developed by **CipherForge** for Software Engineering II (IS2), academic year 2026–2027, POLITEHNICA Bucharest — Faculty of Industrial Engineering and Robotics. The project demonstrates SOLID, OOP, MVC, dependency injection, database-backed CRUD and containerized deployment.

</details>

<details>
<summary><b>Research references</b></summary>
<br />

- [NIST SP 800-38D — Galois/Counter Mode](https://csrc.nist.gov/pubs/sp/800/38/d/final)
- [RFC 8439 — ChaCha20 and Poly1305](https://www.rfc-editor.org/rfc/rfc8439)
- [RFC 5869 — HKDF](https://www.rfc-editor.org/rfc/rfc5869)
- [Microsoft — Cryptography in .NET](https://learn.microsoft.com/en-us/dotnet/standard/security/cryptography-model)

</details>

---

<div align="center">

**CIPHERFORGE / DYNAMIC CIPHER LAB**

*The cipher is part of the experiment.*

`RESEARCH FIRST. CLAIMS SECOND.`

[Back to top](#)

</div>
