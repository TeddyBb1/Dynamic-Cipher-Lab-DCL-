# Research protocol and roadmap

No measured results are published in this repository yet.

## Methodology
- Round-trip: compare recovered bytes with original bytes.
- Avalanche: hold seed, key and relevant parameters constant, changing only one selected input bit.
- Statistics: estimate Shannon entropy and histogram all 256 byte values.
- Performance: record hardware, runtime, file sizes, repetitions, measurement scope, throughput and memory; distinguish authenticated and unauthenticated modes.
- Integrity: verify rejection of modified authenticated containers.

Statistical tests alone cannot establish cryptographic security.

## Roadmap
- [ ] Cipher contracts and container specification
- [ ] Deterministic generator and reversible pipeline
- [ ] MVC, PostgreSQL and CRUD workflows
- [ ] Analysis Lab and reference benchmarks
- [ ] Correctness, malformed-input and integration testing
- [ ] Docker Compose and deployment
- [ ] Reproducible experiments and limitations

## References
- [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final)
- [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439)
- [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869)
- [Cryptography in .NET](https://learn.microsoft.com/en-us/dotnet/standard/security/cryptography-model)
