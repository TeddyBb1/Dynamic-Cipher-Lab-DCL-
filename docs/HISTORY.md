# Development history and its publication

Milestones M01 to M11 were developed locally, before the member branches were published. This page says how the published commits relate to the local ones. Documents and raw data written during development quote the local hashes.

## What was changed for publication
1. **E-mail address.** The local commits used `noreply@users.noreply.github.com`, a placeholder. GitHub assigns that address to an unrelated account, so the published commits use the author's own GitHub no-reply address. The author is the same person; names, dates and messages are unchanged.
2. **One path.** An example command in `docs/crypto/data/m06_mutations_summary.md` contained a Windows user name in one commit (`739899a`). The published commit has `<user>` instead, as the following commit already did. No other file content differs.

Both changes give every commit a new hash. The trees of all other M01 to M10 commits are identical to the local ones.

## M01 to M10: one published commit for each local commit

| Local | Published | Subject |
| :--- | :--- | :--- |
| `6ddf599` | `bc3ae40` | feat(crypto): establish validated DCL-128 foundation and DCLP v1 |
| `a65629e` | `f186a81` | feat(crypto): implement reversible transformations and pipeline |
| `02e2c62` | `d451661` | feat(crypto): implement deterministic DCL-128 profile generator v1 |
| `91680db` | `8526725` | feat(crypto): implement affine S-box generator v2 and nonlinear analysis |
| `2a2a557` | `f16b311` | feat(crypto): implement generator v3 and exact diffusion analysis |
| `739899a` | `bf6c9ba` | feat(crypto): generator v4, multi-round bounds and M05/M06 closure |
| `69e100b` | `8f2d07a` | feat(crypto): M07 key management, DCL engine and authenticated encryption |
| `524d6a5` | `603837a` | M08: frozen .dcl container version 1, portable CLI, independent reference |
| `eae9293` | `d7151b8` | M09: pre-register the experimental protocol |
| `57c3383` | `3d80968` | M09: D-11 owner-only decrypted output, experimental validation, M10 baseline |
| `b44e787` | `7c27244` | M10: performance optimization of the experimental DCL-128 layer |

## M11: split by component
The local commits `dc8f069` and `64a723e` covered the library, the API and the web interface together. Each was split by file path, without editing the files, into one commit per component branch. These commits keep the original date and name their origin in a `Local-commit:` line. Their README changes were left out, because the README of `main` had been rewritten.

| Component | Branch | Based on |
| :--- | :--- | :--- |
| Library, CLI, research data and tools | `member-1/cryptographic-engine` | the first public commits, then merged with `main` |
| API, API tests, start scripts | `member-2/backend-database` | `member-1/cryptographic-engine`, because the API uses the library |
| Web interface, browser tests, user guide | `member-3/frontend-ux` | `main` |
