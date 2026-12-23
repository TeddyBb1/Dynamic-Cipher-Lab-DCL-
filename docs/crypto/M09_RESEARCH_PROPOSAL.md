# M09 research proposal: experimental validation of DCL-128

Status: proposal, not a decision. RESEARCH_ROADMAP.md defines M09 as experimental validation, M10 as performance and M11 as integration; this proposal keeps that order. Nothing here is a security claim.

## 1. Goal

Answer, with reproducible data, what the keyed V4 family with 8 rounds does and does not do, using the frozen engine and the `.dcl` mode 2 as they are. No Generator V5, no cipher change, no format change.

## 2. Questions

| Id | Question | Method | Stop rule |
| :--- | :--- | :--- | :--- |
| Q1 (H4) | Do some generated profiles behave clearly worse than others? | Census over a fixed, pre-registered seed range: avalanche per round, S-box metrics, 4-round byte-support minimum, short cycles on reduced rounds | Budget fixed before the run; report the distribution, not selected seeds |
| Q2 (H5) | Do reduced-round trail bounds separate good profiles from weakened ones? | M06 byte-support tools on the census extremes and on deliberately weakened controls | Report "no separation" if controls are not separated |
| Q3 (H6) | What do statistical tests miss? | The same tests on weakened variants that are known to be broken | One table: test versus weakness found or missed |
| Q4 | How many rounds do simple integral distinguishers reach? | Python or C# experiment on 2 to 5 rounds with fixed data complexity | At most 2^32 encryptions in total |

AES-128 with reduced rounds is the control in every experiment. Passing a statistical test is not evidence of security.

## 3. Engineering carried over from M08

| Item | Why | Suggested place |
| :--- | :--- | :--- |
| Run the test suite and `acceptance.py` on macOS | Not executed in M08 | As soon as a machine or CI runner exists |
| Unsupported-algorithm path on a real system | Only simulated | Same |
| Files over 64 MiB | Section 4 | Separate milestone with its own review; format version 2 |
| Password input | Needs a slow KDF, parameters in the header and key commitment | Format version 2, only if the application needs it |
| Throughput of mode 2 (about 0.6 MiB/s) | Table lookups and dispatch per step | M10 |
| Web application | The library API is ready | M11 |

## 4. Proposal for large files (deferred, not designed in detail)

Use a published construction, STREAM (Hoang, Reyhanitabar, Rogaway, Vizár, 2015), and not a new protocol: fixed-size chunks, each sealed with its own tag; nonce = random prefix, chunk counter, final-chunk flag; the header as associated data of every chunk. This detects reordered, removed and truncated chunks.

Open decisions: the output can only be published after the last chunk verified, so the plaintext must stay in the temporary file until then; chunk size; limits per key; whether mode 2 exists at all for large files. Requires format version 2, new vectors, a new fuzzing run and an independent review.

## 5. Acceptance criteria

- Seeds, budgets and metrics are written down before the runs.
- Raw data and scripts reproduce every table on Windows and Linux.
- Every metric is also reported for the control cipher and for at least one broken variant.
- Negative and inconclusive results are reported.
