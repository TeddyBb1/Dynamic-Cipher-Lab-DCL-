# M11 security review: the local web application

**Scope.** The new layer only:
- `src/DCL.Api`: host, endpoints, service wrappers, profile view;
- `web/src/lib`: HTTP client, download names.

The cryptographic library was reviewed in M07 and M08 and is unchanged by M11. Its only change is an `InternalsVisibleTo` entry for the web assembly.

**Method.**
- The author's threat analysis.
- Automated tests: `tests/DCL.Api.Tests`, `web/tests/e2e.mjs`, `web/tests/unit.mjs`.
- One independent reviewer (a PocketBit code-reviewer agent, about 77,000 tokens), limited to the files above and six concrete questions.

The reviewer's verdict was **no Blocker and no Major finding**. It confirmed the test run (111 of 111 at the time) and reported three Minor findings and two Nits. All five were handled as below.

**Completion pass (2026-12-26).** The author re-read the layer after that review and found two defects the reviewer had missed. Both were reproduced on the running server, then fixed and covered by tests:

| Id | Severity | Finding | Resolution |
| :--- | :--- | :--- | :--- |
| S-1 | Medium | The cross-origin rule and `no-store` applied only to lower-case `/api`, while routing ignores case. A foreign page could trigger `/API/keys` and `/API/profile/*`. It could not read the answers, and encrypt, decrypt, verify and inspect still needed a content type that forces a preflight | **Fixed**: case-insensitive match; `CrossOriginRulesIgnoreThePathCase` (4) |
| S-2 | Medium | `Kestrel:Endpoints` in the configuration, environment or command line replaced the checked address, so the server could listen on every interface. Only someone who controls the server's configuration can do this | **Fixed**: refused at startup and Kestrel's own configuration loader is detached; `KestrelEndpointConfigurationIsRefusedAtStartup` (2) |

These fixes have not had an independent review.

## Threats and controls (verified by tests)

| Threat | Control | Evidence |
| :--- | :--- | :--- |
| Another computer on the network | The server listens on loopback only. A non-loopback `urls` value and any `Kestrel:Endpoints` configuration are refused at startup | `NonLoopbackListeningAddressesAreRefusedAtStartup` (5), `KestrelEndpointConfigurationIsRefusedAtStartup` (2) |
| DNS rebinding: a remote site resolving to 127.0.0.1 | Host allow-list: localhost, 127.0.0.1, [::1]; anything else gets 400 | `NonLoopbackHostHeadersAreRefused` |
| Cross-site request forgery from any open tab | Writes need `X-DCL-Client: web`, which forces a CORS preflight that is never answered. A present `Origin` must equal the server's own origin. `Sec-Fetch-Site` must be same-origin or none on every `/api` request, in any letter case | `CrossOriginWritesAreRefused` (6), `CrossOriginRulesIgnoreThePathCase` (4), `CrossSiteGetsAreRefused`, `PreflightIsNeverAnsweredWithCorsHeaders` |
| Memory or CPU exhaustion | Content-Length is required and bounded (413 before reading). At most 2 operations; the slot is taken before allocation; 503 when full. Minimum request and response data rates. At most 64 connections | `OversizedDeclaredLengthIsRefusedBeforeTheBodyIsRead`, `ConcurrentRequestsBeyondTheLimit…`, `ClientCancellationStops…` |
| Plaintext released before authentication | The response is written only after `DclContainer.Decrypt` returns, and that call authenticates the whole container first | `ModifiedAuthenticatedBytesFailWithoutOutput` (9), E2E "no download" checks (7 variants) |
| Distinguishing a wrong key from tampering | One constant 422 `decryption_failed`, and the same JSON body for both | `WrongKeyGivesTheSameAnswerAsTampering` |
| Silent downgrade or algorithm substitution | Unknown `mode` or `aead` value gives 400. A mode-byte flip is rejected. An unsupported AEAD gives 501, with no fallback | `UnknownOptionsAreRefusedWithoutFallback`, `ModeByteFlipIsNeverASilentDowngrade` |
| Secrets in URLs, logs or errors | The key is in the body only. Logging is warnings only (exception type and path). Error bodies are constant | E2E privacy checks; review question Q3 |
| Secrets left in browser storage | No localStorage, sessionStorage or cookie; keys stay in page memory | E2E privacy checks |
| Third-party requests | All assets are bundled. CSP: `default-src 'self'`, no `data:` fonts, `frame-ancestors 'none'` | E2E "every request went to the local server" |
| Dangerous download names | Path, control, bidi and reserved characters are removed; device names (CON, CONIN$, COM¹) are prefixed; length is capped | `web/tests/unit.mjs` (29 assertions) |
| Temporary plaintext files | None: processing is in memory and there are no multipart uploads. D-11 does not apply to the server | Code: `BoundedBody`, `Endpoints.Run` |

## Independent review findings and resolution

| Id | Severity | Finding | Resolution |
| :--- | :--- | :--- | :--- |
| R1 | Minor | `MinResponseDataRate` was left at Kestrel's default of 240 B/s, so a client reading slowly could hold a slot for hours | **Fixed**: 64 KiB/s with a 10 s grace period (Program.cs) |
| R2 | Minor | The GET endpoints that compute profiles could be triggered cross-site by `no-cors` requests (the response is unreadable, but the server still does the work) | **Fixed**: `Sec-Fetch-Site` is checked on every `/api` request; covered by a test |
| R3 | Minor | The claim that buffers are zeroed was too broad: key and plaintext also pass through Kestrel's pooled pipe buffers, which are not cleared | **Documented** as a residual risk (below); application-owned arrays are zeroed |
| N1 | Nit | `safeName` could split a surrogate pair or keep a trailing dot when it truncated; CONIN$, CONOUT$ and COM¹ were not covered | **Fixed**, with unit tests |
| N2 | Nit | An abort while a response body was downloading surfaced as a raw DOMException | **Fixed**: it becomes `ApiError('cancelled'/'offline')`; no partial result is returned |

## Residual risks (accepted, documented)
1. **Kestrel's memory pool.** Request and response bytes, including the key and plaintext, transit pooled buffers that are returned without being zeroed. They can remain in process memory until reused. This is acceptable for a local, single-user tool; it is not acceptable for a shared server.
2. **Browser memory.** JavaScript cannot guarantee that the key or the decrypted file are wiped. The page zeroes a key when it is replaced or discarded. It keeps the current key and every generated key that was not downloaded until the page is closed, because losing one makes its container unrecoverable. Copies in the JS heap and the blob store are not under the page's control.
3. **Key file permissions.** A key downloaded through the browser receives the download folder's default permissions. The E2E run shows the CLI's own warning about it: "the key file can be read by other accounts". The CLI's `keygen` creates owner-only files; the browser cannot.
4. **Local processes.** Any program running as the same user can call the loopback API without CSRF headers (`Origin` may be absent for non-browser clients). That is equivalent to running the CLI. The tool does not defend against local malware.
5. **Unauthenticated inspection.** Header fields and the profile shown by Inspect come from unauthenticated bytes until the container is verified. The UI labels this.
6. **Memory footprint.** The measured peak working set is 1.0 to 2.2 GiB in a fresh process that ran every size up to 64 MiB sequentially; the value depends on the GC settings (M11_INTEGRATION_REPORT.md). Live data is bounded by the operation gate; the excess is GC retention, not a leak.
7. **No TLS and no authentication.** This is by design for loopback. `Dcl:AllowRemote=true` exists but is **not** reviewed and must not be used without a reverse proxy that provides TLS and access control.

No critical or major finding remains open.
