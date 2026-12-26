export function Guide() {
  return (
    <div className="page guide">
      <div className="page-head"><h1>Guide</h1></div>
      <div className="guide-body">
        <section>
          <h2 className="h2">Where your file goes</h2>
          <p>This page talks to the DCL server running on this computer (address {location.host}). Files and keys are sent to it over the loopback interface, processed in memory by the C# library and returned. Nothing is written to disk by the server and nothing is sent to any other computer. The browser keeps keys only in the page's memory; they disappear when the page is closed or reloaded, and the page warns you first if a new key was not downloaded.</p>
        </section>
        <section>
          <h2 className="h2">Encrypt</h2>
          <ol>
            <li>Choose a file of up to 64 MiB.</li>
            <li>Keep <b>Standard</b> unless you want to demonstrate the experimental layer.</li>
            <li>Use a new random key, or an existing 32-byte key file.</li>
            <li>Encrypt, then download the <b>key</b> and the <b>.dcl</b> container. Store them separately: anyone with both can decrypt; without the key nobody can, including you.</li>
          </ol>
        </section>
        <section>
          <h2 className="h2">Decrypt, verify, inspect</h2>
          <p><b>Decrypt</b> needs the container and its key. The whole container is authenticated before anything is decrypted; if one byte was changed, or the key is wrong, you get “Decryption failed” and no data. The original file name is not stored, so the download is named after the container.</p>
          <p><b>Verify</b> answers only “authentic for this key” or not, without producing the file.</p>
          <p><b>Inspect</b> reads the public header without a key: format, mode, algorithm, sizes, salt, nonce and, in experimental mode, the profile seed. Treat it as unauthenticated until verified.</p>
        </section>
        <section>
          <h2 className="h2">Modes</h2>
          <dl className="kv wide">
            <dt>Standard</dt><dd>AES-256-GCM or ChaCha20-Poly1305 with a key derived by HKDF from your master key. Recommended.</dd>
            <dt>Experimental</dt><dd>The file is first transformed by DCL-128 with a fresh Generator V4 profile, then protected by the same AEAD. Confidentiality and integrity still come only from the AEAD. DCL-128 is an academic construction, not reviewed, and slower (about 30 MiB/s to encrypt).</dd>
          </dl>
        </section>
        <section>
          <h2 className="h2">Errors</h2>
          <dl className="kv wide">
            <dt>Decryption failed</dt><dd>Wrong key, or the container was modified. The two cases look identical on purpose.</dd>
            <dt>Not a valid container</dt><dd>The header is malformed, truncated, of an unknown version or names an unknown algorithm. The reason is shown.</dd>
            <dt>Server busy</dt><dd>Two operations are already running; wait and retry. This bounds memory use.</dd>
            <dt>Server offline</dt><dd>Start it with <span className="mono">scripts/start-web.ps1</span> (Windows) or <span className="mono">scripts/start-web.sh</span>.</dd>
          </dl>
        </section>
        <section>
          <h2 className="h2">Command line</h2>
          <p>Containers and key files are the same as those of the <span className="mono">dcl</span> command line tool: a container made here can be decrypted with <span className="mono">dcl decrypt</span> and the other way round.</p>
        </section>
      </div>
    </div>
  )
}
