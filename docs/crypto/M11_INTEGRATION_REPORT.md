# M11 integration report

**Commit base:** `b44e787`.
**Result:** a local web application that encrypts, decrypts, verifies and inspects files with the real M10 library, in both modes and with both AEADs, plus a Lab with real Generator V4 data. D-12 and D-13 are closed. The library, the CLI and the `.dcl` format are unchanged.

**Two passes.** Commit `dc8f069` (2026-12-23) built the application. A completion pass on 2026-12-26 re-checked it against the protocol and fixed the defects in section 5.1. Results below are from the final code, except where a date says otherwise.

## 1. D-12 and D-13 closure
**The fix.** `tools/research/m09_schema.py` is a new strict reader used by both scripts. It checks:
- the exact header and column order;
- the field count in every row;
- integer fields;
- a known class;
- unique `(class, dataset, index, key, round)` identifiers;
- that the identifier set **equals** the pre-registered set, with nothing missing and nothing extra.

**How the scripts use it.**
- `m09_crosscheck.py` exits 2 on a schema violation, before any comparison (D-12: a duplicate used to overwrite silently).
- `m09_analyze.py` exits 2 and writes no summary (D-13: an incomplete file used to be analysed). Follow-up files are checked against the follow-up list. The main file must also have 256 avalanche samples behind every row (`n_av`), so a file measured with fewer samples is refused.

**Tests.** `test_m09_schema.py` holds 20 negative and positive tests, run on the real data and on modified copies. All pass (`docs/web/evidence/d12_d13_negative_tests.txt`).

**Reproduction, without rerunning the experiments.**
- `m09_tables.md` is byte-identical.
- `m09_summary.json` is identical except for `environment`: the script hash changed, and the protocol commit is reported as `57c3383`, the last commit that touched the protocol file.
- `m09_crosscheck.py m09_small.csv` gives "identical".

The committed M09 outputs were left as they were, as historical records. The regenerated copies are in the evidence folder.

## 2. Frontend choice
Three prototypes exist. All were left untouched.
- **V1** proved the functions.
- **V2** has the strongest identity: a hard-edged technical tool, Archivo wide type plus JetBrains Mono, four operation colours with glyphs, no rounded cards. It scored 6.88 in its independent review.
- **V3** was more polished, but its own review found that its shell "reads as generic warm SaaS" (rounded cards, pills, badges), and it did not beat V2 (6.35 to 6.80).

**Decision.** `web/` reuses V2's design system: `tokens.css`, `base.css`, the component CSS without the simulated stage strip and byte matrix, the icons, the operation glyphs and colours, and the radio-group keyboard pattern.

The pages were rewritten against the real API instead of the mock service:
- **Removed:** the Playground and the simulated avalanche and throughput, because they showed illustrative transformations that are not DCL. The "Prototype · simulated" mark is replaced by a "Local server" status.
- **Kept:** the colour, letter and glyph coding of operations, now applied to the five real kinds (S, P, R, M, K).

## 3. Architecture
```
DCL.Cryptography  (unchanged; InternalsVisibleTo dcl-web for the S-box/diffusion analyzers)
DCL.Cli           (unchanged)
DCL.Api           ASP.NET Core minimal API + static UI, one origin, loopback only
  LocalOnly          host allow-list, same-origin rule, security headers, loopback check at startup
  Endpoints          info, keys, encrypt, decrypt, verify, inspect, profile; one bounded pipeline (Run)
  FileCryptoService  typed wrapper of DclContainer: no cryptography of its own, no fallback
  ProfileService     public V4 profile view and library metrics; subkeys never computed
  OperationGate      at most N concurrent operations, refuse with 503, slot taken before allocation
web/              React 19 + Vite, V2 design system; built into DCL.Api/wwwroot
tests/DCL.Api.Tests   integration tests on a real Kestrel socket
web/tests             browser E2E (Playwright, headless Chrome), unit tests, screenshots, HTTP timing
```

**Decisions.**
1. **Raw `key‖data` octet-stream bodies, not multipart.** ASP.NET buffers multipart forms above 64 KiB into temporary files on disk, which would write plaintext there. A raw body also keeps the key out of URLs and headers.
2. **In-memory processing only.** The 64 MiB format limit makes this possible, and it removes D-11's temporary-file risk on the server entirely.
3. **Refuse instead of queueing.** The gate refuses with 503 rather than queueing, so memory is bounded by about 2 × 3 × 64 MiB of live data.
4. **Same origin.** The UI is served by the API, so no CORS is needed. Writes require a custom header that a foreign page cannot send without a preflight. The `Host` check stops DNS rebinding.
5. **Inspect sends 96 bytes plus the total length**, not the whole file.
6. **Keys come from the server's CSPRNG** through `POST /api/keys` and stay in page memory. No passwords, accounts or storage were added: none is required by an existing document.
7. **`TieredCompilationQuickJitForLoops=false`** (section 6).

## 4. Verification (all executed on the final code)

| Suite | Platform | Result | Evidence |
| :--- | :--- | :--- | :--- |
| `DCL.Api.Tests`, real Kestrel | Windows 11 | **119 passed, 0 failed** | `docs/web/evidence/api_tests_windows.txt` |
| `DCL.Api.Tests` | Ubuntu 22.04, WSL2, kernel 6.18 | **119 passed, 0 failed**; `start-web.sh` starts and serves the UI (UI build reused) | `api_tests_linux.txt` |
| Browser E2E, Playwright 1.66.1 and headless Chrome | Windows 11 | **136 of 136 checks passed** | `browser_e2e_windows.txt` |
| Web unit tests | Node 26 | 29 assertions passed | `web_unit.txt` |
| Full regression suite, `DCL.Cryptography.Tests` | Windows 11 | **1005 tests, 981 passed, 0 failed, 24 skipped** (the same opt-in skips as M10) | `full_suite_windows.txt` |
| D-12 and D-13 tests and reproduction | Windows 11 | 20 passed; tables identical; crosscheck identical | `d12_*`, `d13_*` |
| `dotnet format --verify-no-changes` | | Clean for DCL.Api and DCL.Api.Tests (DCL.Cryptography: checked 2026-12-23, unchanged since) | |

**API coverage.**
- **Round trips:** 44 cases, byte-for-byte by SHA-256 — 2 modes × 2 AEADs × 11 inputs (0, 1, 15, 16, 17 bytes, 1 MiB, TXT, PNG, JPEG, PDF, ZIP).
- **Sizes:** 10 MiB in both modes. The maximum of 64 MiB is accepted and 64 MiB + 1 byte is refused, in both modes.
- **Tampering:** 9 fields — wrong key, salt, nonce, seed, ciphertext, tag.
- **Malformed input:** 11 cases — magic, version, mode, AEAD id, flags, key schedule, truncation, trailing byte, short input, two length-field variants.
- **Protocol:** unknown options, a declared oversize refused before reading, CORS and origin cases, security headers, loopback at startup.
- **Load:** busy plus slot release, 8 parallel independent requests, client cancellation.
- **CLI interop:** both directions, in both modes, including a key file made by the web app.

**Browser E2E coverage.**
- **Round trips:** 17, through the real UI, with the downloaded file compared by SHA-256. They cover the 5 real fixtures (TXT, PNG, JPEG, PDF, ZIP) in both modes, plus empty, 1 MiB and 10 MiB files, and the 64 MiB maximum in both modes.
- **Keys:** a generated key that was not downloaded survives a second encryption, a change of operation and a visit to another page; reloading asks first; the late-saved key decrypts its container.
- **State:** a late result never appears under another operation; a double click on Encrypt does not cancel it.
- **Rejections:** 7 kinds, each with no download.
- **Verify, inspect and profile hand-off:** checked.
- **Oversize:** refused in the page with no POST sent; a 31-byte key file is refused.
- **Cancellation:** a 64 MiB experimental encryption is cancelled, and the next operation works.
- **Concurrency:** two concurrent browsers.
- **CLI interop:** both directions, through the UI.
- **Keyboard:** operation arrows, Tab order, visible focus, profile-map arrows, skip link.
- **Responsive:** no horizontal overflow on 4 pages at 3 sizes; the mobile menu works.
- **Privacy:** only local requests, no key in any URL, the client header on every POST, empty storage, no application errors.

**Fixtures.** `tests/fixtures/` holds genuine files: PDF, PNG and JPEG rendered by headless Chrome, a ZIP from Python's zipfile, and UTF-8 Romanian text (`web/tests/make-fixtures.mjs`).

**Screenshots.** `docs/web/screenshots/`: 22 PNGs made by the automated script. The author inspected them visually at desktop, tablet and mobile sizes. That is manual visual verification by the author, which is separate from the automated layout checks.

## 5. Defects found during M11 and fixed
1. **Fonts blocked by the CSP.** Vite inlined small font files as `data:` URLs, which the CSP blocked. Fixed with `assetsInlineLimit: 0`.
2. **Menu button without a name.** The mobile Menu button had no accessible name, because its text is hidden on small screens. Found by the E2E test; fixed with an `aria-label`.
3. **Result hidden on mobile.** On mobile, the result appeared below the form, out of view. It now scrolls into view.
4. **Slow first operations.** The first operations of a fresh process ran tier-0 JIT code: 64 KiB in mode 2 took 14.9 ms in the library instead of 2.5 ms. Fixed by the runtime setting (section 6).
5. **Review findings.** R1, R2, N1 and N2 were fixed (M11_SECURITY_REVIEW.md).
6. **Errors in my own tests, corrected.** A header-length test changed a high byte, so the expected reason was wrong. The oversize test needed `Expect: 100-continue`. The E2E needed full reloads between cases.

### 5.1 Defects of `dc8f069` found and fixed in the completion pass
| Id | Defect | Fix and test |
| :--- | :--- | :--- |
| S-1 | The cross-origin rule and `no-store` compared `/api` case-sensitively, but routing ignores case: `/API/keys` bypassed them | Case-insensitive match; `CrossOriginRulesIgnoreThePathCase` |
| S-2 | A `Kestrel:Endpoints` configuration replaced the checked address and listened on `0.0.0.0` | Refused at startup; `KestrelEndpointConfigurationIsRefusedAtStartup` |
| U-1 | `start-web.ps1` failed (exit 155) where PATH has only .NET runtimes and the SDK is in `~/.dotnet`. `start-web.sh` was not executable | Both scripts look for a real .NET 10 SDK in both places; `.sh` is executable and always checked out with LF |
| U-2 | A new key that was not downloaded was zeroed without warning by a second encryption, a change of operation or a page change, which made its container unrecoverable | Such keys stay in the page, listed with Download and Discard; closing the page asks first; E2E "unsaved key" |
| U-3 | A result could appear under another operation, Cancel had no effect while hashing, a double click on Encrypt cancelled it, and a file dropped outside the drop zone replaced the page | Only the latest run may write a result; inputs are inert while running; E2E "state" (the stray drop has no automated test) |
| U-4 | The value of an S-box fixed point was invisible (CSS class name collision) | Renamed; E2E check |

The behaviour before the fixes is recorded in `docs/web/evidence/reproduced_defects_dc8f069.txt` for S-1, S-2 and U-1. U-2 and U-3 were found by reading the code; the new tests were not run against the old build. U-4 was visible in the old screenshot.

## 6. Measured performance (Windows 11, i7-13650HX, Release)
**Method.** `web/tests/timing.mjs`: a Node `fetch` client on the same machine, one warm-up and then 5 repetitions, medians. "Kernel" is the library time the server reports in `Server-Timing`; "end to end" adds the HTTP transfer, server copies and client handling. The browser adds its own blob handling, which is not separated here. Raw data: `docs/web/evidence/e2e_timing_windows.csv`.

| Size | Mode | Encrypt: kernel / end to end (ms) | Decrypt: kernel / end to end (ms) | End to end MiB/s (enc / dec) |
| ---: | :--- | :--- | :--- | :--- |
| 64 KiB | standard | 0.06 / 1.5 | 0.05 / 1.4 | 41 / 46 |
| 64 KiB | DCL | 2.5 / 3.5 | 2.6 / 3.8 | 18 / 17 |
| 1 MiB | standard | 0.40 / 6.0 | 0.52 / 6.7 | 167 / 150 |
| 1 MiB | DCL | 33.9 / 39.0 | 11.1 / 22.7 | 26 / 44 |
| 10 MiB | standard | 4.0 / 47 | 6.6 / 50 | 212 / 201 |
| 10 MiB | DCL | 277 / 319 | 70 / 110 | 31 / 91 |
| 64 MiB | standard | 25 / 293 | 16 / 279 | 219 / 230 |
| 64 MiB | DCL | 1977 / 2288 | 516 / 858 | 28 / 75 |

The table is the run of 2026-12-23. **On 2026-12-26 the same computer was 1.2 to 2.0 times slower end to end**, including AES-GCM in the library, which M11 does not touch: 64 MiB took 521 / 568 ms (standard, encrypt / decrypt) and 3,835 / 1,033 ms (DCL) end to end. An A/B run on that day of `dc8f069` against the final code gave similar times (64 MiB DCL encrypt 3,711 and 3,550 ms), so the difference comes from the state of the computer, not from the changes. Its cause was not identified. Raw data: `e2e_timing_windows_2026-12-26.csv`, `timing_ab_dc8f069.csv`, `timing_ab_final.csv`. Peak working set on 2026-12-26: 1,294 MiB.

**Reading the table** (2026-12-23).
- In standard mode the HTTP path dominates: about 200 MiB/s end to end, against more than 2 GiB/s in the library.
- In DCL mode the library dominates, at about 30 MiB/s to encrypt, consistent with M10.

**Runtime settings compared** (raw files `runtime_config_*.csv`).

| Setting | 64 KiB DCL encrypt | 64 MiB DCL encrypt | Peak working set |
| :--- | :--- | :--- | :--- |
| Default (Server GC, tiered JIT) | 14.9 ms | 1883 ms | 1134 MiB |
| Workstation GC | 14.2 ms | 1808 ms | 2238 MiB |
| Workstation GC, no tiering | 2.4 ms | 1980 ms | 2083 MiB |
| QuickJitForLoops off + heap limit 1 GiB | 2.5 ms | 1794 ms | 1003 MiB |
| QuickJitForLoops off + GCConserveMemory 7 | 2.7 ms | 1820 ms | 1303 MiB |
| **Chosen: QuickJitForLoops off, final build** | **2.5 ms** | **1977 ms** | **1275 MiB** |

**Choice.** The loop setting removes the warm-up penalty at no measurable large-file cost; differences of about 5 % between runs are within the M10 run-to-run variation. A hard heap limit was not adopted: it lowers the peak only slightly and turns a burst into an out-of-memory risk.

**Peak memory.** Peak memory in a fresh process that runs every size up to 64 MiB is about 1.0 to 1.3 GiB. That is retention by the garbage collector, not live data. It is listed as a limitation; no new optimization milestone was opened.

## 7. Platforms
- **Verified:**
  - Windows 11 with Chrome (headless, automated) for the UI, the API and the full suite;
  - Ubuntu 22.04 in WSL2 for the API integration suite.
- **Not verified:** macOS; Firefox and Safari; real mobile devices (only emulated viewports); screen readers; Linux outside WSL2; ARM64.

## 8. Known limitations
- Processing is in memory and limited to 64 MiB. There is no streaming, by design.
- There are no accounts, passwords or persistence.
- A key downloaded through the browser gets default file permissions.
- Kestrel's pooled buffers are not zeroed.
- There is no progress percentage inside one operation; the state is honestly indeterminate.
- The research page shows precomputed data only.
- `Dcl:AllowRemote` is unreviewed.
- The memory footprint is in section 6.

## 9. Reproduction
```sh
scripts/start-web.ps1        # or scripts/start-web.sh; then open http://127.0.0.1:5288
dotnet run --project tests/DCL.Api.Tests -c Release
cd web && node tests/unit.mjs && DCL_CLI=../src/DCL.Cli/bin/Release/net10.0/dcl node tests/e2e.mjs && node tests/timing.mjs && node tests/shots.mjs
python -I tools/research/test_m09_schema.py .
python -I tools/m11/make_research_json.py .     # regenerates web/src/data/research.json from the committed M09/M10 data
```
