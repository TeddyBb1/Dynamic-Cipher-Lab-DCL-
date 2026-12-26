# Technical design

Proposed design, not an implemented or audited specification.

## Cipher instances
A fresh seed drives a versioned deterministic generator of bounded reversible transformations: bijective substitution, positional permutation, rotation and mixing. Decryption applies inverse operations in reverse order. Distinct seeds do not guarantee distinct profiles. The generator does not generate arbitrary executable code.

## Container
The proposed .dcl format contains magic, version, mode, instance ID, reconstruction parameters, nonce/KDF parameters where required, ciphertext and an authentication tag in protected mode. Keys and passwords must not be embedded.

## Security
Experimental mode is for non-sensitive datasets. Protected mode is planned to wrap experimental output in standard AEAD. Its guarantees depend on the standard primitive and correct implementation. Authenticate decoding metadata and verify authentication before inverse processing. Use secure randomness, nonce uniqueness, standard key derivation, bounded parsing and file-size limits; avoid logging or storing plaintext secrets. Neither mode is production-ready.

## Architecture
Razor MVC and thin controllers call application service interfaces. Cipher, benchmark and persistence interfaces isolate implementations. EF Core manages PostgreSQL; file storage is abstracted. Strategy, Factory, Repository and dependency injection support SOLID design.
