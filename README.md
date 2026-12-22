<img src="assets/dcl-editorial.svg" alt="Dynamic Cipher Lab — Generate, Transform, Analyze" width="100%">

[Research](#01--the-research-question) · [Engine](#02--inside-the-engine) · [Laboratory](#03--the-laboratory) · [Architecture](#04--system-architecture) · [Team](#05--development-workstreams) · [Roadmap](#06--roadmap)

# What if the cipher itself changed?

Dynamic Cipher Lab (DCL) is an experimental cryptography research project exploring a different approach to file encryption: generating a reproducible cipher instance for each encryption operation.

The cipher is not just a tool. **It is the subject of the experiment.**

`C# / .NET` · `ASP.NET Core MVC` · `PostgreSQL` · `Docker`

> [!IMPORTANT]
> Research prototype, not a production security product. The experimental cipher family has not been independently security-audited.

## 01 / The research question

Conventional encryption uses a specified algorithm with changing keys and parameters. DCL investigates a parameterized family of reversible transformation pipelines, generated from fresh seeds and reconstructed deterministically for decryption.

<img src="assets/cipher-flow.gif" width="100%" alt="Illustrative transformation profiles for three file encryption operations">

<sub>Concept animation — not measured cryptographic output. Different seeds may produce the same profile.</sub>

## 02 / Inside the engine

| GENERATE | TRANSFORM | RECONSTRUCT |
| :--- | :--- | :--- |
| Derive a valid profile from a fresh seed. | Execute reversible transformations with derived key material. | Rebuild the profile and apply its inverse. |

```text
                         PROFILE GENERATOR
                         seed → configuration
                                  │
                                  ▼
  INPUT FILE ──────► REVERSIBLE TRANSFORMATIONS ──────► OUTPUT
                     substitution / permutation
                       rotation / mixing
                                  │
                                  ▼
                      VERSIONED .dcl CONTAINER
```

The proposed engine uses bounded, invertible transformations rather than generating arbitrary executable code. A versioned profile generator enables deterministic reconstruction. In the planned protected mode, standard authenticated encryption wraps the experimental output.

## 03 / The laboratory

| Workspace | Purpose |
| :--- | :--- |
| **Cipher Studio** | Encrypt, decrypt and inspect generated profiles. |
| **Cipher Vault** | Manage encrypted file records. |
| **Analysis Lab** | Explore entropy, byte distributions, avalanche behavior and correctness. |
| **Benchmark Arena** | Compare measured performance with AES-256-GCM and ChaCha20-Poly1305. |
| **Experiment Archive** | Preserve configurations and reproducible research results. |

### Measure everything. Assume nothing.

| Research dimension | Measurement |
| :--- | :--- |
| Correctness | Byte-for-byte round-trip recovery |
| Diffusion | Controlled single-bit avalanche experiments |
| Statistics | Shannon entropy and byte-frequency distribution |
| Performance | Runtime, throughput and memory consumption |
| Integrity | Rejection of modified authenticated containers |

These are planned research capabilities. Published measurements will distinguish authenticated and unauthenticated modes, record the experimental environment and hold relevant parameters constant during controlled tests. Entropy and avalanche behavior alone do not establish security.

## 04 / System architecture

```mermaid
flowchart TD
    UI["Research interface / Razor MVC"] --> APP["Application services"]
    APP --> ENGINE["Dynamic cipher engine"]
    APP --> LAB["Analysis and benchmarks"]
    APP --> STORE["Persistence interfaces"]
    ENGINE --> AEAD["Standard AEAD adapters"]
    STORE --> DB[("PostgreSQL")]
    STORE --> FS["File storage"]
```

Target architecture: modular monolith, thin controllers, dependency injection, focused interfaces and replaceable implementations. The design applies SOLID principles through Strategy, Factory and Repository patterns.

## 05 / Development workstreams

Four contributors. Four engineering responsibilities. One integrated research platform.

| Workstream | Scope | Branch |
| :--- | :--- | :--- |
| **01 / Cryptographic Engine** | Generator, reversible cipher, key parameters, file format | [Explore branch](https://github.com/TeddyBb1/Dynamic-Cipher-Lab-DCL-/tree/member-1/cryptographic-engine) |
| **02 / Backend & Database** | MVC, EF Core, PostgreSQL, services and CRUD | [Explore branch](https://github.com/TeddyBb1/Dynamic-Cipher-Lab-DCL-/tree/member-2/backend-database) |
| **03 / Frontend & UX** | Interface, dashboard, visualization and workflows | [Explore branch](https://github.com/TeddyBb1/Dynamic-Cipher-Lab-DCL-/tree/member-3/frontend-ux) |
| **04 / Cryptanalysis & DevOps** | Reference ciphers, experiments, testing, Docker and CI | [Explore branch](https://github.com/TeddyBb1/Dynamic-Cipher-Lab-DCL-/tree/member-4/cryptanalysis-devops) |

Each workstream develops independently. Integration into `main` is intended to take place through reviewed pull requests.

## 06 / Roadmap

- [ ] Define cipher contracts and container specification.
- [ ] Implement deterministic generation and reversible transformations.
- [ ] Integrate MVC, PostgreSQL and CRUD workflows.
- [ ] Deliver research interface and reference benchmarks.
- [ ] Validate correctness, malformed inputs and integration.
- [ ] Package the application with Docker Compose.
- [ ] Publish reproducible experiments and limitations.

The public repository currently presents the research design. Build instructions and measured results will be added when the corresponding implementation is published.

## Technical reference

<details>
<summary>Proposed cipher and container specification</summary>

The generator produces valid substitution maps, positional permutations, reversible rotations and mixing operations within bounded round configurations. Standard key derivation is used where required.

The proposed container carries a magic value, version, mode, instance identifier, reconstruction parameters, nonce and KDF parameters where required, ciphertext and an authentication tag in protected mode. Keys and passwords must not be embedded. Metadata affecting decoding must be authenticated before the experimental inverse pipeline runs.

</details>

<details>
<summary>Security model and limitations</summary>

Experimental mode is intended only for non-sensitive research datasets. Protected mode is planned to use standard AEAD; its guarantees depend on the standard primitive and correct implementation, not on the experimental transformations. Neither mode is production-ready.

Design priorities include secure randomness, nonce uniqueness, authenticated metadata, bounded parsing, file-size limits and avoiding plaintext-secret logging or storage. The generator is intended to be public.

</details>

<details>
<summary>Research references</summary>

- [NIST SP 800-38D — Galois/Counter Mode](https://csrc.nist.gov/pubs/sp/800/38/d/final)
- [RFC 8439 — ChaCha20 and Poly1305](https://www.rfc-editor.org/rfc/rfc8439)
- [RFC 5869 — HKDF](https://www.rfc-editor.org/rfc/rfc5869)
- [Microsoft — Cryptography in .NET](https://learn.microsoft.com/en-us/dotnet/standard/security/cryptography-model)

</details>

---

**CIPHERFORGE / DYNAMIC CIPHER LAB**

POLITEHNICA Bucharest · Faculty of Industrial Engineering and Robotics  
Software Engineering II (IS2) · 2026–2027

*Research first. Claims second.*
