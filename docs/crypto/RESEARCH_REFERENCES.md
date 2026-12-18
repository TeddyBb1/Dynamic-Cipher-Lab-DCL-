# DCL-128 research references

Status: living document · Last checked: 2026-12-17

> This list supports a research plan. It does not claim that DCL-128 is secure, novel or better than AES or ChaCha20. Citing a source here does not mean DCL-128 inherits its properties.

Related documents: [RESEARCH_ROADMAP.md](RESEARCH_ROADMAP.md), [SECURITY_MODEL.md](SECURITY_MODEL.md), [DCL128_SPECIFICATION.md](DCL128_SPECIFICATION.md).

## 1. How to read the status labels

Verification status describes what was actually done with the source on 2026-12-17.

| Verification status | Meaning |
| :--- | :--- |
| OPENED | The page or document was opened and read as text. The "Used for" note says how much was read. |
| SEARCH-ONLY | Only bibliographic metadata from search results was seen. Content claims come from background knowledge and must be checked against the source before they are cited in a report. |
| NOT VERIFIED | The source could not be opened. Treat the citation as unconfirmed. |

Evidence class describes how DCL-128 uses the source.

| Class | Meaning |
| :--- | :--- |
| Established | Well-known technique or requirement from the literature or a standard |
| Hypothesis | A claim the project will test (H1 to H6 in [RESEARCH_ROADMAP.md](RESEARCH_ROADMAP.md)) |
| Likely not novel | A design idea that prior work probably already covers |
| Possibly novel | An open question; a shallow search found no prior work, which is not proof of novelty |

## 2. References

| No. | Reference | Link | Verification status | Used for |
| :--- | :--- | :--- | :--- | :--- |
| 1 | B. Schneier, "Description of a New Variable-Length Key, 64-Bit Block Cipher (Blowfish)", FSE 1993, LNCS 809 (1994) | https://www.schneier.com/paper-blowfish-fse.html | OPENED | Key-dependent S-boxes produced by iterating the cipher (521 iterations) |
| 2 | B. Schneier, J. Kelsey, D. Whiting, D. Wagner, C. Hall, N. Ferguson, "Twofish" (1998) | https://www.schneier.com/academic/twofish/ | OPENED (index page); paper PDF unreadable | Key-dependent S-boxes with a fixed MDS matrix. The design details cited here come from background knowledge, not from the opened page. |
| 3 | S. Vaudenay, "On the weak keys of Blowfish", FSE 1996, LNCS 1039, pp. 27-32 | https://infoscience.epfl.ch/record/99388 | SEARCH-ONLY | Weak keys from S-box collisions: precedent for weak profile classes (H4) |
| 4 | A. Biryukov, L. Perrin, "On Reverse-Engineering S-Boxes with Hidden Design Criteria or Structure", CRYPTO 2015, LNCS 9251 | https://eprint.iacr.org/2015/976 | SEARCH-ONLY | Hidden structure in S-boxes can be recovered: the profile must be assumed public |
| 5 | K. Nyberg, "Differentially uniform mappings for cryptography", EUROCRYPT 1993, LNCS 765 | https://www.doi.org/10.1007/3-540-48285-7_6 | SEARCH-ONLY | Differential uniformity as an S-box quality measure (H1) |
| 6 | S. Vaudenay, "On the Lai-Massey Scheme", ASIACRYPT 1999, LNCS 1716 | https://link.springer.com/doi/10.1007/978-3-540-48000-6_2 | SEARCH-ONLY | Lai-Massey as an invertible structure |
| 7 | J. Daemen, V. Rijmen, "The Wide Trail Design Strategy", Cryptography and Coding 2001, LNCS 2260; book "The Design of Rijndael", 2nd ed., Springer 2020 | https://cs.ru.nl/~joan/papers/JDA_VRI_Wide_2001.pdf | SEARCH-ONLY (PDF unreadable) | Wide-trail strategy, branch number and MDS diffusion (H2, H3, H5) |
| 8 | A. F. Webster, S. E. Tavares, "On the Design of S-Boxes", CRYPTO 1985, LNCS 218, DOI 10.1007/3-540-39799-X_41 | https://doi.org/10.1007/3-540-39799-X_41 | SEARCH-ONLY | Strict avalanche criterion |
| 9 | M. Dworkin, NIST SP 800-38D, "Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC", 2007 | https://csrc.nist.gov/pubs/sp/800/38/d/final | NOT VERIFIED | AES-GCM as the standard AEAD for Protected mode |
| 10 | L. Bassham et al., NIST SP 800-22 Rev. 1a, "A Statistical Test Suite for Random and Pseudorandom Number Generators for Cryptographic Applications", 2010 | https://csrc.nist.gov/pubs/sp/800/22/r1/upd1/final | NOT VERIFIED | A random-number test suite, not a cipher-strength test |
| 11 | Y. Nir, A. Langley, RFC 8439, "ChaCha20 and Poly1305 for IETF Protocols", 2018 | https://www.rfc-editor.org/rfc/rfc8439 | OPENED | Nonce uniqueness is the key security consideration |
| 12 | H. Krawczyk, P. Eronen, RFC 5869, "HMAC-based Extract-and-Expand Key Derivation Function (HKDF)", 2010 | https://www.rfc-editor.org/rfc/rfc5869 | OPENED (title, authors, date only) | HKDF for subkey derivation |
| 13 | D. McGrew, RFC 5116, "An Interface and Algorithms for Authenticated Encryption", 2008 | https://www.rfc-editor.org/rfc/rfc5116 | OPENED | A nonce must be distinct per key (section 2.1) |
| 14 | Microsoft Learn, `AesGcm` class | https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.aesgcm | OPENED | Constructors without a tag size are obsolete since .NET 8; use `AesGcm(key, tagSizeInBytes)` |
| 15 | Microsoft Learn, `ChaCha20Poly1305` class | https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.chacha20poly1305 | OPENED | Check `IsSupported` before use |

Sources listed in the research notes only as "to retrieve manually" (no link or verification): Luby and Rackoff (1988), Matsui on linear cryptanalysis, Biham and Shamir on differential cryptanalysis, FIPS 197, Khufu and Khafre, Heys and Tavares. No source was found for literature on randomly generated cipher families. Do not cite any of these until the text has been read.

## 3. Established, hypothesis, likely not novel, possibly novel

### Established

| Statement | Sources |
| :--- | :--- |
| Key-dependent S-boxes are an old, published technique (Blowfish, Twofish) | 1, 2 |
| Wide-trail design and MDS diffusion are the basis of Rijndael and Twofish | 2, 7 |
| Feistel and Lai-Massey structures are invertible regardless of whether the round function is invertible | 6; Feistel from background knowledge |
| S-box quality is measured by maximum DDT entry, maximum LAT entry, nonlinearity, algebraic degree and bijectivity | 5, 8 |
| AEAD nonces must not repeat under one key; nonce uniqueness is mandatory | 11, 13 |
| NIST SP 800-22 tests random number generators; passing it is not evidence of cipher strength | 10 (not verified) |

### Hypotheses to test

| Hypothesis | Roadmap milestone | Prior art that motivates it |
| :--- | :--- | :--- |
| H1: random 8-bit permutations are poor S-boxes; filtering on DDT and LAT helps | M04 | 5, 8 |
| H2: fixed MDS diffusion with random S-boxes beats random linear layers on active-S-box counts | M05 | 2, 7 |
| H3: rejecting generated linear layers below a branch-number threshold is affordable | M05 | 7 |
| H4: profile variety creates weak-profile classes | M03, M09 | 3 |
| H5: reduced-round active-S-box bounds can be computed for generated profiles | M09 | 7 |
| H6: statistical distinguisher tests catch only gross bugs | M09 | 10 (not verified) |

### Likely not novel

Prior work probably covers each of these. DCL-128 must not present them as contributions.

- Per-key S-boxes.
- Key-dependent permutations and rotations.
- Diffusion by multiplication in GF(2^8).
- Feistel, substitution-permutation and Lai-Massey structures.
- Per-file keys through HKDF combined with an AEAD.

### Possibly novel

- Generating the whole validated structure per file (substitution tables, permutations, rotations, mixing matrices, round layout) as a first-class design, with a validator and a canonical encoding.

Novelty is an open question. The search behind this document was shallow, and no source on randomly generated cipher families was found. Absence of a found source is not evidence of novelty. No novelty claim is made.

## 4. Known weaknesses of this design space

| Weakness | Source or basis |
| :--- | :--- |
| Weak keys or weak profiles may exist | 3 |
| Hidden structure can be recovered; secrecy of the profile cannot be assumed | 4 |
| Random S-boxes have poor worst-case DDT and LAT, so per-profile checks are needed, and those checks can themselves be buggy | 5; project analysis |
| Expensive setup per file limits use on small files | Project analysis; to be measured in M10 |
| The generated family has had no cryptanalytic review | Project status |
| Passing statistical tests is not security | 10 (not verified); H6 |
| A custom cipher never replaces a standard AEAD | [SECURITY_MODEL.md](SECURITY_MODEL.md) |

## 5. Update rules

- Add a source only after opening it, or add it with the status SEARCH-ONLY or NOT VERIFIED.
- Never raise a status without opening the source. Record the access date.
- Any claim in a report that rests on a SEARCH-ONLY or NOT VERIFIED source must say so.
