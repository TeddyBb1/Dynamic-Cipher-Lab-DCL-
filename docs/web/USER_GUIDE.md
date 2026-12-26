# Dynamic Cipher Lab web application: user guide

## Start
You need the .NET 10 SDK (on PATH or in `~/.dotnet`, the per-user install folder) and Node.js 20.19 or later. Run from the repository root:

```powershell
scripts/start-web.ps1            # Windows
```
```sh
scripts/start-web.sh             # Linux or macOS
```

The script installs the UI dependencies once (`npm ci`), builds the UI into `src/DCL.Api/wwwroot` and starts the server. Then open **http://127.0.0.1:5288**. Stop it with Ctrl+C.

Options:
- another port: `-Port 5300`, or `start-web.sh 5300`;
- reuse the last UI build: `-SkipUiBuild`, or `SKIP_UI_BUILD=1`.

You can also start it without the scripts:
```sh
cd web && npm ci && npm run build && cd ..
dotnet run --project src/DCL.Api -c Release -- --urls http://127.0.0.1:5288
```

## Where data goes
The page sends files and keys to the DCL server **on this computer**, over the loopback interface:
- The server processes them in memory with the C# library and stores nothing.
- Nothing is sent to other hosts: there are no third-party requests, fonts or analytics.
- The browser keeps keys only in the page's memory, until the page is closed. It does not use localStorage, cookies or URLs for them.
- Downloaded files, including key files, go to your browser's download folder with that folder's normal permissions. Move key files somewhere private.

## Pages
- **/files.** Encrypt, decrypt, verify, inspect. These are the workflows described in the in-app Guide.
- **/profile (Lab).** The real public parameters of a Generator V4 profile, from three possible sources: an inspected container, a seed you enter, or a random sample. These are the transformation sequence, S-box tables and metrics, permutations, rotations, mixing matrices and branch numbers. Round keys are secret and never shown.
- **/research (Lab).** Precomputed M09 and M10 measurements (avalanche by round, throughput, diagnostic verdicts), labelled as such.
- **/guide.** Short in-app help.

## Encrypt in four steps
1. Choose a file (at most 64 MiB; a larger file is refused before upload).
2. Keep **Standard** mode, or choose **Experimental DCL-128** to demonstrate the research layer. It adds no proven security.
3. Use **New random key**, or **Existing key file** (exactly 32 bytes; CLI key files work).
4. Click **Encrypt**, then **Download key** and **Download `<name>.dcl`**. Keep the two apart. Losing the key means the file cannot be recovered.

A new key that was not downloaded stays on the Files page, under "A key is not saved yet", until you download or discard it. Closing or reloading the page loses it, so the browser asks first.

Decrypt needs the container and its key. Any change to the container, or a wrong key, gives the same "Decryption failed" error, and no data is released. The original file name is not stored, so the recovered file is named after the container.

## Limits
- At most 64 MiB per file, processed entirely in memory.
- Two operations at a time (configurable with `Dcl:MaxConcurrentOperations`); a third gets "Server busy".
- Progress inside one operation is not measured. The page shows an honest indeterminate state with the elapsed time and a working Cancel button.
