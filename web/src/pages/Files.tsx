import { useEffect, useRef, useState } from 'react'
import * as api from '@/lib/api'
import { ApiError, MAX_CONTAINER, MAX_PLAINTEXT, type Aead, type HeaderView, type Mode } from '@/lib/api'
import { containerName, download, formatBytes, formatMs, recoveredName, sha256Hex } from '@/lib/files'
import { FilePick, KeyFilePick, type KeyState } from '@/components/Pickers'
import { Icon } from '@/components/icons'
import { useApp } from '@/state/app'

type Op = 'encrypt' | 'decrypt' | 'verify' | 'inspect'
const OPS: Op[] = ['encrypt', 'decrypt', 'verify', 'inspect']

type Outcome =
  | { kind: 'encrypted'; blob: Blob; name: string; mode: Mode; aead: Aead; inSize: number; inSha: string; outSha: string; totalMs: number; kernelMs: number | null }
  | { kind: 'decrypted'; blob: Blob; name: string; sha: string; totalMs: number; kernelMs: number | null }
  | { kind: 'verified'; authentic: boolean; totalMs: number }
  | { kind: 'inspected'; header: HeaderView; verified: boolean | null }

type Run = { state: 'idle' } | { state: 'running'; label: string; started: number } | { state: 'done'; outcome: Outcome } | { state: 'failed'; error: ApiError }

const AEAD_NAME: Record<Aead, string> = { aes: 'AES-256-GCM', chacha: 'ChaCha20-Poly1305' }

function zero(k: KeyState | null) { k?.bytes.fill(0) }
/** A generated key that protects an existing container and was never downloaded: destroying it would make that container unrecoverable. */
const pending = (k: KeyState | null): k is KeyState => !!k && k.source === 'generated' && !k.saved && !!k.container
const keyFileName = (k: KeyState) => (k.container ?? 'dcl.dcl').replace(/\.dcl$/, '') + '.key'

export function Files() {
  const { server, openProfile } = useApp()
  const [op, setOp] = useState<Op>('encrypt')
  const [file, setFile] = useState<File | null>(null)
  const [fileError, setFileError] = useState<string | null>(null)
  const [mode, setMode] = useState<Mode>('aead')
  const [aead, setAead] = useState<Aead>('aes')
  const [keyChoice, setKeyChoice] = useState<'new' | 'file'>('new')
  const [key, setKey] = useState<KeyState | null>(null)
  const [keyError, setKeyError] = useState<string | null>(null)
  const [run, setRun] = useState<Run>({ state: 'idle' })
  const abort = useRef<AbortController | null>(null)
  const outRef = useRef<HTMLElement>(null)
  // On narrow screens the result is below the form: bring it into view when it changes.
  useEffect(() => { if (run.state !== 'idle' && matchMedia('(max-width: 900px)').matches) outRef.current?.scrollIntoView({ block: 'start' }) }, [run.state])

  // Only the latest run may write a result: an answer that arrives after the operation, file or key changed is dropped.
  const runId = useRef(0)
  const invalidate = () => { runId.current++; abort.current?.abort() }

  // Replaced keys are zeroed, except those still needed: they wait in `unsaved` until downloaded or explicitly discarded.
  const [unsaved, setUnsaved] = useState<KeyState[]>([])
  const retire = (k: KeyState | null) => { if (pending(k)) setUnsaved((u) => [...u, k]); else zero(k) }
  const saveKey = (k: KeyState) => {
    download(new Blob([k.bytes as BlobPart]), keyFileName(k))
    if (k === key) setKey({ ...k, saved: true })
    else { setUnsaved((u) => u.filter((x) => x !== k)); zero(k) }
  }
  const discardKey = (k: KeyState) => {
    if (k === key) setKey(null)
    else setUnsaved((u) => u.filter((x) => x !== k))
    zero(k)
  }
  const waiting = [...unsaved, ...(pending(key) && !(run.state === 'done' && run.outcome.kind === 'encrypted') ? [key] : [])]
  const mustWarn = unsaved.length > 0 || pending(key)
  useEffect(() => {
    if (!mustWarn) return
    const ask = (e: BeforeUnloadEvent) => e.preventDefault()
    addEventListener('beforeunload', ask)
    return () => removeEventListener('beforeunload', ask)
  }, [mustWarn])

  const switchOp = (next: Op) => {
    if (next === op) return
    invalidate()
    setOp(next); setFile(null); setFileError(null); setRun({ state: 'idle' }); setKeyError(null)
  }
  const resetResult = () => { if (run.state !== 'running') { invalidate(); setRun({ state: 'idle' }) } }

  const supported = (a: Aead) => server?.algorithms.find((x) => x.id === a)?.supported !== false
  const needsKey = op !== 'inspect'
  const keyReady = op === 'encrypt' ? (keyChoice === 'new' || key?.source === 'file') : !!key
  const canRun = !!file && (!needsKey || keyReady) && run.state !== 'running' && supported(aead)

  async function start() {
    if (!file) return
    invalidate()
    const id = runId.current
    const controller = new AbortController()
    abort.current = controller
    const show = (r: Run) => { if (runId.current === id) setRun(r) }
    const started = performance.now()
    const begin = (label: string) => show({ state: 'running', label, started })
    const notCancelled = () => { if (controller.signal.aborted) throw new ApiError('cancelled', 'Cancelled. No output was produced.') }
    let fresh: KeyState | null = null // a key generated by this run, owned here until its container exists
    try {
      if (op === 'encrypt') {
        let k = key
        if (keyChoice === 'new') {
          begin('Generating a key')
          retire(key); setKey(null)
          k = fresh = { bytes: await api.newKey(controller.signal), source: 'generated', name: 'dcl.key', saved: false }
        }
        begin(mode === 'dcl' ? 'Encrypting (experimental mode)' : 'Encrypting')
        const res = await api.encrypt(k!.bytes, file, mode, aead, controller.signal)
        const [inSha, outSha] = await Promise.all([sha256Hex(file), sha256Hex(res.value)])
        notCancelled()
        if (fresh) { setKey({ ...fresh, container: containerName(file.name) }); fresh = null }
        show({ state: 'done', outcome: { kind: 'encrypted', blob: res.value, name: containerName(file.name), mode, aead, inSize: file.size, inSha, outSha, totalMs: res.totalMs, kernelMs: res.kernelMs } })
      } else if (op === 'decrypt') {
        begin('Authenticating and decrypting')
        const res = await api.decrypt(key!.bytes, file, controller.signal)
        const sha = await sha256Hex(res.value)
        notCancelled()
        show({ state: 'done', outcome: { kind: 'decrypted', blob: res.value, name: recoveredName(file.name), sha, totalMs: res.totalMs, kernelMs: res.kernelMs } })
      } else if (op === 'verify') {
        begin('Verifying')
        const res = await api.verify(key!.bytes, file, controller.signal)
        show({ state: 'done', outcome: { kind: 'verified', authentic: res.value, totalMs: res.totalMs } })
      } else {
        begin('Reading the header')
        const header = await api.inspect(file, controller.signal)
        show({ state: 'done', outcome: { kind: 'inspected', header, verified: null } })
      }
    } catch (e) {
      zero(fresh)
      show({ state: 'failed', error: e instanceof ApiError ? e : new ApiError('client', 'The browser could not complete the operation.') })
    } finally {
      if (abort.current === controller) abort.current = null
    }
  }

  async function verifyInspected(header: HeaderView) {
    if (!file || !key) return
    invalidate()
    const id = runId.current
    const controller = new AbortController()
    abort.current = controller
    const show = (r: Run) => { if (runId.current === id) setRun(r) }
    try {
      const res = await api.verify(key.bytes, file, controller.signal)
      show({ state: 'done', outcome: { kind: 'inspected', header, verified: res.value } })
    } catch (e) {
      show({ state: 'failed', error: e instanceof ApiError ? e : new ApiError('client', 'Verification could not run.') })
    }
  }

  function decryptThis(o: Extract<Outcome, { kind: 'encrypted' }>) {
    const container = new File([o.blob], o.name, { type: 'application/octet-stream' })
    setOp('decrypt'); setFile(container); setFileError(null); setRun({ state: 'idle' }) // the key in memory is reused
  }

  const isContainerOp = op !== 'encrypt'
  return (
    <div className="page files">
      <div className="page-head">
        <h1>Files</h1>
        <div className="seg ops" role="radiogroup" aria-label="Operation">
          {OPS.map((o) => <button key={o} role="radio" aria-checked={op === o} onClick={() => switchOp(o)}>{o}</button>)}
        </div>
      </div>

      <div className="fx">
        {waiting.length > 0 && (
          <section className="unsaved" aria-label="Unsaved keys">
            <b>{waiting.length === 1 ? 'A key is not saved yet' : `${waiting.length} keys are not saved yet`}</b>
            <p>Each key exists only in this page. If it is discarded, or the page is closed, its container can never be decrypted.</p>
            <ul>{waiting.map((k, i) => (
              <li key={i}><span className="fn">{keyFileName(k)}</span>
                <button className="btn sm" onClick={() => saveKey(k)}><Icon name="download" />Download key</button>
                <button className="btn sm" onClick={() => discardKey(k)}>Discard key</button></li>
            ))}</ul>
          </section>
        )}
        <section className="fx-form" aria-label="Input">
          <div inert={run.state === 'running'}>
          <div className="blk">
            <FilePick
              label={isContainerOp ? '01 · Container (.dcl)' : '01 · File'}
              file={file}
              accept={isContainerOp ? '.dcl,application/octet-stream' : undefined}
              maxBytes={isContainerOp ? MAX_CONTAINER : MAX_PLAINTEXT}
              limitText={isContainerOp ? 'Up to 64 MiB + 128 bytes' : 'Up to 64 MiB'}
              onFile={(f, err) => { setFile(f); setFileError(err ?? null); resetResult() }}
            />
            {fileError && <p className="field-err" role="alert"><Icon name="x" />{fileError}</p>}
          </div>

          {op === 'encrypt' && (
            <div className="blk">
              <span className="label">02 · Mode</span>
              <div className="choice" role="radiogroup" aria-label="Mode">
                <button role="radio" aria-checked={mode === 'aead'} onClick={() => { setMode('aead'); resetResult() }}>
                  <b>Standard</b><span>Authenticated encryption only. Recommended.</span>
                </button>
                <button role="radio" aria-checked={mode === 'dcl'} onClick={() => { setMode('dcl'); resetResult() }}>
                  <b>Experimental DCL-128</b><span>A Generator V4 profile inside the same authenticated encryption. For research: it adds no proven security.</span>
                </button>
              </div>
              <span className="label sub">Algorithm</span>
              <div className="seg aead" role="radiogroup" aria-label="Algorithm">
                {(['aes', 'chacha'] as Aead[]).map((a) => (
                  <button key={a} role="radio" aria-checked={aead === a} disabled={!supported(a)} onClick={() => { setAead(a); resetResult() }} title={supported(a) ? undefined : 'Not available on this computer'}>{AEAD_NAME[a]}</button>
                ))}
              </div>
            </div>
          )}

          {needsKey && (
            <div className="blk">
              <span className="label">{op === 'encrypt' ? '03 · Key' : '02 · Key'}</span>
              {op === 'encrypt' && (
                <div className="seg keychoice" role="radiogroup" aria-label="Key source">
                  <button role="radio" aria-checked={keyChoice === 'new'} onClick={() => { setKeyChoice('new'); resetResult() }}>New random key</button>
                  <button role="radio" aria-checked={keyChoice === 'file'} onClick={() => { setKeyChoice('file'); resetResult() }}>Existing key file</button>
                </div>
              )}
              {op === 'encrypt' && keyChoice === 'new'
                ? <p className="hint">A fresh 32-byte key is created for this file. You will save it after encryption; without it the file cannot be recovered.</p>
                : <KeyFilePick keyState={key?.source === 'file' || op !== 'encrypt' ? key : null} onKey={(k) => { if (k !== key) retire(key); setKey(k); setKeyError(null); resetResult() }} onError={setKeyError} />}
              {keyError && <p className="field-err" role="alert"><Icon name="x" />{keyError}</p>}
            </div>
          )}

          </div>
          <div className="blk act">
            {run.state === 'running'
              ? <button className="btn primary wide" onClick={(e) => { if (e.detail < 2) abort.current?.abort() /* the second half of a double click on Encrypt is not a cancel */ }}><Icon name="x" />Cancel</button>
              : <button className="btn primary wide" disabled={!canRun} onClick={() => void start()}>{op === 'verify' ? 'Verify authenticity' : op === 'inspect' ? 'Read header' : op[0].toUpperCase() + op.slice(1)}</button>}
            <p className="hint">{op === 'inspect' ? 'Only the first 96 bytes are sent; no key is needed.' : 'Sent to the local server on this computer, processed in memory, never stored.'}</p>
          </div>
        </section>

        <section className="fx-out" ref={outRef} aria-live="polite" aria-label="Result">
          <Result run={run} op={op} keyState={key} onSaveKey={saveKey} onDecryptThis={decryptThis}
            onVerifyInspected={verifyInspected} onOpenProfile={openProfile} canVerify={!!key} keyPicker={op === 'inspect'
              ? <KeyFilePick keyState={key} onKey={(k) => { if (k !== key) retire(key); setKey(k); setKeyError(null); invalidate() }} onError={setKeyError} /> : null} />
        </section>
      </div>
    </div>
  )
}

function Elapsed({ started }: { started: number }) {
  const [, tick] = useState(0)
  useEffect(() => { const t = setInterval(() => tick((n) => n + 1), 200); return () => clearInterval(t) }, [])
  return <span className="mono">{formatMs(performance.now() - started)}</span>
}

function Result(props: {
  run: Run; op: Op; keyState: KeyState | null; onSaveKey: (k: KeyState) => void; onDecryptThis: (o: Extract<Outcome, { kind: 'encrypted' }>) => void
  onVerifyInspected: (h: HeaderView) => void; onOpenProfile: (seed: string) => void; canVerify: boolean; keyPicker: React.ReactNode
}) {
  const { run, op } = props
  if (run.state === 'idle') return <IdleNote op={op} />
  if (run.state === 'running') return (
    <div className="state running" role="status">
      <span className="spinner" aria-hidden /> <b>{run.label}…</b> <Elapsed started={run.started} />
      <p className="hint">Progress is not measured inside one operation, so no percentage is shown. Cancel stops the server-side work; no output is produced.</p>
    </div>
  )
  if (run.state === 'failed') return <Failure error={run.error} />
  const o = run.outcome
  if (o.kind === 'encrypted') return <Encrypted o={o} keyState={props.keyState} onSaveKey={props.onSaveKey} onDecryptThis={props.onDecryptThis} />
  if (o.kind === 'decrypted') return (
    <div className="state ok">
      <h2 className="out-title"><Icon name="check" />Authenticated and decrypted</h2>
      <dl className="kv">
        <dt>output</dt><dd>{o.name} · {formatBytes(o.blob.size)}</dd>
        <dt>sha-256</dt><dd>{o.sha}</dd>
        <Times total={o.totalMs} kernel={o.kernelMs} />
      </dl>
      <div className="row"><button className="btn primary" onClick={() => download(o.blob, o.name)}><Icon name="download" />Download {o.name}</button></div>
      <p className="hint">The container does not store the original file name; rename the file if needed. Compare the SHA-256 with the original to confirm an exact copy.</p>
    </div>
  )
  if (o.kind === 'verified') return (
    <div className={`state ${o.authentic ? 'ok' : 'bad'}`}>
      <h2 className="out-title"><Icon name={o.authentic ? 'check' : 'x'} />{o.authentic ? 'Authentic for this key' : 'Not authentic'}</h2>
      <p>{o.authentic ? 'The header and the ciphertext were not modified and belong to this key. Nothing was decrypted.' : 'Either the key is wrong or the container was modified. The two cases cannot be told apart, by design. Nothing was decrypted.'}</p>
      <dl className="kv"><Times total={o.totalMs} kernel={null} /></dl>
    </div>
  )
  return <Inspected {...props} />
}

function IdleNote({ op }: { op: Op }) {
  const text: Record<Op, string> = {
    encrypt: 'Produces a .dcl container. The file name is not stored in it; its size, mode and algorithm are visible to anyone who has the container.',
    decrypt: 'The whole container is authenticated before any byte is decrypted. A wrong key and a modified container give the same error.',
    verify: 'Checks that the container is authentic for a key, without producing the decrypted file.',
    inspect: 'Shows the public header. These values are not authenticated until the container is verified with its key.',
  }
  return <div className="state idle"><p>{text[op]}</p></div>
}

function Times({ total, kernel }: { total: number; kernel: number | null }) {
  return <><dt>time</dt><dd>{formatMs(total)} end to end{kernel !== null ? ` · ${formatMs(kernel)} in the cryptographic library` : ''}</dd></>
}

function Failure({ error }: { error: ApiError }) {
  const title: Record<string, string> = {
    decryption_failed: 'Decryption failed', format_rejected: 'Not a valid .dcl container', cancelled: 'Cancelled', offline: 'Server not reachable',
    busy: 'Server busy', too_large: 'File too large', unsupported_algorithm: 'Algorithm not available',
  }
  return (
    <div className="state bad" role="alert">
      <h2 className="out-title"><Icon name="x" />{title[error.code] ?? 'Operation refused'}</h2>
      <p>{error.message}</p>
      {error.reason && <p className="mono small">reason: {error.reason}</p>}
      {error.code === 'decryption_failed' && <p className="hint">No decrypted data was released.</p>}
    </div>
  )
}

function Encrypted({ o, keyState, onSaveKey, onDecryptThis }: { o: Extract<Outcome, { kind: 'encrypted' }>; keyState: KeyState | null; onSaveKey: (k: KeyState) => void; onDecryptThis: (o: Extract<Outcome, { kind: 'encrypted' }>) => void }) {
  const generated = keyState?.source === 'generated'
  return (
    <div className="state ok">
      <h2 className="out-title"><Icon name="check" />Encrypted</h2>
      <dl className="kv">
        <dt>container</dt><dd>{o.name} · {formatBytes(o.blob.size)}</dd>
        <dt>mode</dt><dd>{o.mode === 'aead' ? 'standard' : 'experimental DCL-128 inside AEAD'} · {AEAD_NAME[o.aead]}</dd>
        <dt>input sha-256</dt><dd>{o.inSha}</dd>
        <dt>output sha-256</dt><dd>{o.outSha}</dd>
        <Times total={o.totalMs} kernel={o.kernelMs} />
      </dl>
      {generated && (
        <div className={`keybox${keyState.saved ? ' saved' : ''}`}>
          <div>
            <b>{keyState.saved ? 'Key file downloaded' : 'Save the key file'}</b>
            <p>Whoever has this key can decrypt the container; without it, nobody can, including you. The server does not keep it, and this page forgets it when closed or reloaded.</p>
          </div>
          <button className={`btn${keyState.saved ? '' : ' primary'}`} onClick={() => onSaveKey(keyState)}>
            <Icon name="download" />{keyState.saved ? 'Download key again' : 'Download key'}
          </button>
        </div>
      )}
      <div className="row">
        <button className={`btn${generated && !keyState.saved ? '' : ' primary'}`} onClick={() => download(o.blob, o.name)}><Icon name="download" />Download {o.name}</button>
        <button className="btn" onClick={() => onDecryptThis(o)}>Decrypt it now</button>
      </div>
      {o.mode === 'dcl' && <p className="hint">Experimental mode: confidentiality and integrity come from {AEAD_NAME[o.aead]} alone. The DCL-128 layer is an academic construction and is not claimed to add security.</p>}
    </div>
  )
}

function Inspected({ run, onVerifyInspected, onOpenProfile, canVerify, keyPicker }: Parameters<typeof Result>[0]) {
  if (run.state !== 'done' || run.outcome.kind !== 'inspected') return null
  const { header: h, verified } = run.outcome
  return (
    <div className="state">
      <div className={`authline ${verified === true ? 'ok' : verified === false ? 'bad' : ''}`}>
        {verified === true ? <><Icon name="check" /><b>Authenticated with this key.</b> The fields below and the ciphertext are authentic.</>
          : verified === false ? <><Icon name="x" /><b>Not authentic</b> for this key: wrong key or modified container.</>
            : <><b>Unauthenticated.</b> Anyone could have written these values. Verify with the key to trust them.</>}
      </div>
      <table className="hdr">
        <caption className="sr-only">Public header of the container</caption>
        <tbody>
          <tr><th>format</th><td>.dcl version {h.format_version}</td></tr>
          <tr><th>mode</th><td>{h.mode_code} · {h.mode === 'aead' ? 'standard AEAD' : 'experimental DCL-128 inside AEAD'}</td></tr>
          <tr><th>algorithm</th><td>{h.aead_code} · {h.aead_name}{h.aead_supported ? '' : ' (not available on this computer)'}</td></tr>
          <tr><th>key schedule</th><td>version {h.key_schedule_version}</td></tr>
          <tr><th>generator</th><td>{h.generator_version === 0 ? '0 · none (standard mode has no profile)' : `version ${h.generator_version}`}</td></tr>
          <tr><th>ciphertext</th><td>{h.payload_length.toLocaleString('en-US')} bytes</td></tr>
          <tr><th>container</th><td>{h.container_length.toLocaleString('en-US')} bytes</td></tr>
          <tr><th>original size</th><td>{h.plaintext_min_length === h.plaintext_max_length ? `${h.plaintext_min_length.toLocaleString('en-US')} bytes` : `${h.plaintext_min_length.toLocaleString('en-US')} to ${h.plaintext_max_length.toLocaleString('en-US')} bytes (padding)`}</td></tr>
          <tr><th>salt</th><td className="hex">{h.salt_hex}</td></tr>
          <tr><th>nonce</th><td className="hex">{h.nonce_hex}</td></tr>
          <tr><th>profile seed</th><td className="hex">{h.seed_hex}</td></tr>
          <tr><th>not stored</th><td>file name, content</td></tr>
        </tbody>
      </table>
      {h.profile && (
        <div className="profline">
          <span>Profile fingerprint <span className="mono">{h.profile.fingerprint_sha256.slice(0, 16)}…</span> · {h.profile.rounds.length} rounds · {h.profile.transformation_count} transformations</span>
          <button className="btn sm" onClick={() => onOpenProfile(h.seed_hex)}>Open profile<Icon name="arrow" /></button>
        </div>
      )}
      {verified === null && (
        <div className="verify-inline">
          <span className="label">Verify with key</span>
          {keyPicker}
          <button className="btn" disabled={!canVerify} onClick={() => onVerifyInspected(h)}>Verify</button>
        </div>
      )}
    </div>
  )
}
