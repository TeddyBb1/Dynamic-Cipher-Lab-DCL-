<div align="center">

# D Y N A M I C &nbsp; C I P H E R &nbsp; L A B

### DCL // EXPERIMENTAL CRYPTOGRAPHIC ENGINE

**ONE FILE. ONE CIPHER.**

*What if the cipher changed every time the file did?*

![Status](https://img.shields.io/badge/STATUS-IN_DEVELOPMENT-111827?style=for-the-badge)
![Research](https://img.shields.io/badge/CRYPTOGRAPHY-EXPERIMENTAL-7C3AED?style=for-the-badge)
![Architecture](https://img.shields.io/badge/ARCHITECTURE-SOLID_%2F_MVC-2563EB?style=for-the-badge)

[The Concept](#01--the-concept) · [The Engine](#02--the-engine) · [The Laboratory](#03--the-laboratory) · [Architecture](#04--architecture) · [Roadmap](#06--roadmap)

</div>

---

## 01 / The Concept

> **The key is not the only thing that changes. The cipher changes with it.**

Conventional encryption relies on a defined algorithm with variable keys and other parameters. Dynamic Cipher Lab explores a different design space: a **parameterized family of reversible transformations**, instantiated dynamically for individual file-encryption operations.

Instead of selecting a single fixed transformation pipeline, DCL is designed to generate a reproducible cipher instance from a fresh seed. The instance defines the sequence and configuration of transformations used to process the file.

The objective is not to replace AES or to claim that randomness in the algorithm makes encryption stronger. It is to build a controlled environment in which dynamic cipher structures can be generated, inspected, reversed, measured and challenged.

**DCL is both an encryption-engine prototype and an interactive cryptographic research laboratory.**

```text
 DCL / CONCEPTUAL ENGINE TRACE
 ────────────────────────────────────────────────────────────
 INPUT             CIPHER INSTANCE             OUTPUT
 ────────────────────────────────────────────────────────────
 document.pdf  ──► DCL-A81F / profile A    ──► document.dcl
 archive.zip   ──► DCL-7C92 / profile B    ──► archive.dcl
 image.png     ──► DCL-E4B6 / profile C    ──► image.dcl
 ────────────────────────────────────────────────────────────
 Different instances. Reproducible transformations.
```

*Illustrative trace, not live engine output. Short identifiers are display labels only.*

## 02 / The Engine

### Dynamic by design. Deterministic when reproduced.

The proposed engine separates cipher generation from cipher execution. A fresh seed determines a validated transformation profile; encryption executes that profile, while decryption reconstructs it and applies the inverse operations in reverse order.

```mermaid
flowchart TD
    F[Input file] --> G[Dynamic Cipher Generator]
    S[Fresh seed and versioned parameters] --> G
    G --> P[Validated cipher profile]
    P --> E[Experimental encryption pipeline]
    K[Encryption key] --> E
    E --> O[Experimental ciphertext]
    O --> A[Optional standard AEAD protection]
    A --> C[Versioned DCL container]
    C --> V[Vault or download]
    V --> D[Validate and reconstruct profile]
    D --> R[Reverse transformation pipeline]
    R --> X[Recovered file]
```

The reverse path must authenticate and remove any outer AEAD protection before experimental decoding.

### Cipher anatomy

| Component | Purpose |
| :--- | :--- |
| **Instance seed** | Fresh random input for reproducible profile generation. |
| **Transformation profile** | Ordered, bounded sequence of supported reversible operations. |
| **Substitution** | Bijective byte mappings with defined inverse mappings. |
| **Permutation** | Reversible rearrangement of data positions. |
| **Rotation / mixing** | Reversible bit-level transformations. |
| **Round configuration** | Validated round structure within defined experimental limits. |
| **Key schedule** | Versioned derivation of per-stage key material using standard primitives. |
| **Container metadata** | Format version and the parameters necessary for reconstruction. |

A cipher instance is generated per encryption operation, including when the same file is encrypted again. Instances are configurations within a common cipher family, not independently proven new cryptographic primitives. A large instance space does not itself imply security or mathematically guarantee that no two profiles can coincide.

### A container, not just ciphertext

The proposed `.dcl` format will carry the information required to recover a file without relying on undocumented server state.

```text
 DCL CONTAINER / PROPOSED FORMAT
 ┌───────────┬───────────┬──────────┬──────────────────┐
 │ MAGIC     │ VERSION   │ MODE     │ INSTANCE ID      │
 ├───────────┴───────────┴──────────┴──────────────────┤
 │ PROFILE RECONSTRUCTION PARAMETERS                  │
 ├─────────────────────────────────────────────────────┤
 │ NONCE / KDF PARAMETERS (IF REQUIRED BY MODE)         │
 ├─────────────────────────────────────────────────────┤
 │ CIPHERTEXT                                         │
 ├─────────────────────────────────────────────────────┤
 │ AUTHENTICATION TAG (STANDARD AEAD MODE)             │
 └─────────────────────────────────────────────────────┘
```

Keys and passwords are never intended to be embedded in the container. Public metadata affecting decoding must be authenticated in the protected mode. This layout is a design sketch, not a finalized binary specification.

## 03 / The Laboratory

DCL is designed to expose the behavior of the cipher family rather than hide it behind a single Encrypt button.

| Module | Planned capabilities |
| :--- | :--- |
| **Cipher Studio** | Upload, encrypt, decrypt and inspect file-specific cipher profiles. |
| **Cipher Vault** | Create, view, rename, organize and delete encrypted file records. |
| **Analysis Lab** | Avalanche measurements, byte distributions, entropy and round-trip verification. |
| **Benchmark Arena** | Compare runtime and throughput against standard encryption algorithms. |
| **Experiment Archive** | Save, edit, rerun and remove experiment configurations; inspect recorded results. |

### What gets measured?

| Metric | Measurement |
| :--- | :--- |
| Round-trip correctness | Recovered bytes must match the original bytes exactly. |
| Avalanche behavior | Fraction of output bits changed after a controlled one-bit input change. |
| Byte entropy | Shannon entropy estimate over ciphertext bytes, in bits per byte. |
| Byte distribution | Frequency histogram of ciphertext values. |
| Performance | Encryption/decryption time, throughput and memory usage. |
| Tamper handling | Rejection of altered ciphertext or authenticated metadata in protected mode. |

For avalanche experiments, randomness and profile parameters are held constant so that only the selected input bit changes. Benchmark reports will identify hardware, runtime, file size, cipher mode, repetitions and measurement scope. Authenticated and unauthenticated modes will be clearly distinguished.

> [!IMPORTANT]
> Statistical appearance, high entropy and avalanche scores do not prove cryptographic security. No benchmark or security claim is made before actual results exist.

### Reference implementations

- **DCL Dynamic Cipher** — the experimental, configurable transformation engine.
- **AES-256-GCM** — authenticated-encryption reference using the .NET cryptography library.
- **ChaCha20-Poly1305** — additional authenticated-encryption reference, subject to runtime support.

## 04 / Architecture

**One application. Explicit boundaries. Replaceable components.**

DCL is planned as an ASP.NET Core MVC modular monolith, not a distributed system. Controllers orchestrate HTTP requests, services own application logic, and persistence is isolated from the presentation layer.

```mermaid
flowchart TB
    UI[Razor Views / Web UI] --> CT[Thin MVC Controllers]
    CT --> DTO[DTOs and View Models]
    CT --> SI[Application service interfaces]
    SI --> AS[Application services]
    AS --> CI[Cipher and analysis interfaces]
    CI --> CG[Dynamic Cipher Engine]
    CI --> ST[Standard AEAD implementations]
    CI --> BL[Benchmark and analysis engine]
    AS --> RI[Persistence interfaces]
    RI --> EF[EF Core / DbContext]
    EF --> DB[(PostgreSQL)]
    RI --> FS[(Encrypted file storage)]
```

### Engineering principles

| Principle | Design decision |
| :--- | :--- |
| **S — Single Responsibility** | Profile generation, transformations, container handling, benchmarking and persistence are separated. |
| **O — Open/Closed** | New transformation strategies and benchmark algorithms can be registered without changing controllers. |
| **L — Liskov Substitution** | Implementations sharing a contract must satisfy its behavioral guarantees; experimental and authenticated modes expose different capabilities explicitly. |
| **I — Interface Segregation** | Focused interfaces for reversible transforms, authenticated encryption, analysis and persistence. |
| **D — Dependency Inversion** | Application logic depends on abstractions, composed through the native .NET DI container. |

**Planned patterns:** Strategy · Factory · Repository · Dependency Injection.

### Technology stack

![C Sharp](https://img.shields.io/badge/C%23-512BD4?style=flat-square&logo=dotnet&logoColor=white)
![ASP.NET Core](https://img.shields.io/badge/ASP.NET_Core-MVC-512BD4?style=flat-square&logo=dotnet&logoColor=white)
![EF Core](https://img.shields.io/badge/Entity_Framework-Core-512BD4?style=flat-square)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-4169E1?style=flat-square&logo=postgresql&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-2496ED?style=flat-square&logo=docker&logoColor=white)
![GitHub](https://img.shields.io/badge/GitHub-181717?style=flat-square&logo=github&logoColor=white)

<details>
<summary><b>Proposed repository structure</b></summary>

```text
dynamic-cipher-lab/
├── src/
│   ├── DCL.Web/                 # MVC controllers, views, DTOs, DI
│   ├── DCL.Application/         # Use cases and service contracts
│   ├── DCL.Domain/              # Cipher profiles and domain models
│   └── DCL.Infrastructure/      # Crypto adapters, EF Core, storage
├── tests/
│   ├── DCL.UnitTests/
│   └── DCL.IntegrationTests/
├── docs/                       # Architecture, cipher spec, research notes
├── scripts/                    # Docker lifecycle scripts
├── Dockerfile
├── compose.yaml
├── .env.example
└── README.md
```

This is the target layout, not a claim about files already present.

</details>

## 05 / Security Model

DCL explicitly separates experimentation from protection of real data.

| Mode | Purpose |
| :--- | :--- |
| **Experimental** | Generate and study dynamic cipher instances using non-sensitive test data. No production security guarantee. |
| **Protected** | Proposed standard AEAD layer around the experimental output; confidentiality and integrity rely on the standard primitive and its correct implementation, not on the custom transformations. |

> [!WARNING]
> DCL is an academic research prototype. Its custom cipher family has not been independently reviewed or cryptanalyzed. Do not use the experimental mode for passwords, credentials, personal records or other sensitive information. The proposed protected mode is not production-ready or security-audited either.

Security engineering priorities include secure random generation, standard key derivation where applicable, nonce uniqueness, authentication before decoding, bounded parsing, file-size limits and avoiding storage or logging of plaintext secrets.

The cipher design is intended to be documented openly. Security must not depend on an attacker being unaware of the generator or transformation rules.

## 06 / Roadmap

| Phase | Deliverable | Status |
| :--- | :--- | :--- |
| 00 | Define architecture, cipher contract and container format | Design |
| 01 | Build reversible transformation pipeline and deterministic generator | Planned |
| 02 | Implement MVC application, file vault and CRUD workflows | Planned |
| 03 | Implement analysis, reference algorithms and benchmark reports | Planned |
| 04 | Add correctness, malformed-input and integration tests | Planned |
| 05 | Containerize application and database; prepare deployment scripts | Planned |
| 06 | Publish findings, limitations and reproducible experiments | Planned |

### Definition of done

- [ ] Encrypt and recover arbitrary supported files byte-for-byte.
- [ ] Generate fresh, reproducible cipher profiles for independent encryption operations.
- [ ] Reject malformed profiles and corrupted protected containers.
- [ ] Demonstrate complete CRUD workflows through the web UI.
- [ ] Produce reproducible analysis and benchmark reports with real measurements.
- [ ] Run the web application and database through Docker Compose.
- [ ] Document security limitations and the experimental cipher specification.

## 07 / Getting Started

The repository is in the design / initial development phase. Build and deployment instructions will be added when the runnable scaffold is available.

The intended local deployment will use a .NET web container, PostgreSQL and persistent volumes for application data. Docker lifecycle scripts and an example environment configuration will be included with the implementation.

## 08 / Research Context

Developed by **CipherForge** for the *Software Engineering II (IS2)* project, academic year 2026–2027, POLITEHNICA Bucharest — Faculty of Industrial Engineering and Robotics.

The project explores dynamic cryptographic structures while demonstrating modular object-oriented design, MVC, SOLID principles, dependency injection, database-backed CRUD workflows and containerized deployment.

<details>
<summary><b>Reference material</b></summary>

- [NIST SP 800-38D — Galois/Counter Mode (GCM)](https://csrc.nist.gov/pubs/sp/800/38/d/final)
- [RFC 8439 — ChaCha20 and Poly1305 for IETF Protocols](https://www.rfc-editor.org/rfc/rfc8439)
- [RFC 5869 — HMAC-based Extract-and-Expand Key Derivation Function](https://www.rfc-editor.org/rfc/rfc5869)
- [Microsoft — Cryptography in .NET](https://learn.microsoft.com/en-us/dotnet/standard/security/cryptography-model)

</details>

---

<div align="center">

### DCL // CIPHERFORGE

**Don't just change the key. Explore changing the cipher.**

`RESEARCH FIRST. CLAIMS SECOND.`

</div>
