import { useId, useRef, useState } from 'react'
import { KEY_LENGTH } from '@/lib/api'
import { formatBytes } from '@/lib/files'
import { Icon } from './icons'

/** File chooser with drag and drop. Size limits are checked before anything is uploaded. */
export function FilePick({ label, file, onFile, accept, maxBytes, limitText }: {
  label: string; file: File | null; onFile: (f: File | null, error?: string) => void; accept?: string; maxBytes: number; limitText: string
}) {
  const input = useRef<HTMLInputElement>(null)
  const [over, setOver] = useState(false)
  const id = useId()
  const take = (f: File | undefined) => {
    if (!f) return
    if (f.size > maxBytes) onFile(null, `${f.name} is ${formatBytes(f.size)}; the limit is ${limitText}. Nothing was uploaded.`)
    else onFile(f)
  }
  return (
    <div className="pick">
      <span className="label" id={id}>{label}</span>
      {file && (
        <div className="fileline">
          <div className="fn">{file.name}</div>
          <div className="muted mono small">{formatBytes(file.size)}{file.size !== 0 && file.size >= 1024 ? ` · ${file.size.toLocaleString('en-US')} bytes` : ''}</div>
        </div>
      )}
      <div
        className={`drop${over ? ' over' : ''}`}
        onDragOver={(e) => { e.preventDefault(); setOver(true) }}
        onDragLeave={() => setOver(false)}
        onDrop={(e) => { e.preventDefault(); setOver(false); take(e.dataTransfer.files[0]) }}
      >
        <button type="button" className="link-btn" aria-describedby={id} onClick={() => input.current?.click()}>{file ? 'Choose another file' : 'Choose a file'}</button>
        <span> or drop it here. {limitText}.</span>
        <input ref={input} type="file" hidden accept={accept} onChange={(e) => { take(e.target.files?.[0]); e.target.value = '' }} />
      </div>
    </div>
  )
}

/** `container`: the container a generated key protects; set only once that container exists. */
export interface KeyState { bytes: Uint8Array; source: 'generated' | 'file'; name: string; saved: boolean; container?: string }

/** Reads a key file: exactly 32 bytes, kept only in this page's memory. */
export function KeyFilePick({ keyState, onKey, onError }: { keyState: KeyState | null; onKey: (k: KeyState | null) => void; onError: (m: string) => void }) {
  const input = useRef<HTMLInputElement>(null)
  const take = async (f: File | undefined) => {
    if (!f) return
    if (f.size !== KEY_LENGTH) { onKey(null); onError(`A DCL key file has exactly 32 bytes; ${f.name} has ${f.size.toLocaleString('en-US')}.`); return }
    onKey({ bytes: new Uint8Array(await f.arrayBuffer()), source: 'file', name: f.name, saved: true })
  }
  return (
    <div className="keyfile">
      {keyState && (
        <div className="fileline">
          <div className="fn">{keyState.source === 'file' ? keyState.name : `Key of ${keyState.container ?? 'this session'}`}</div>
          <div className="muted mono small">32-byte key · in memory only{keyState.saved ? '' : ' · not saved yet'}</div>
        </div>
      )}
      <button type="button" className="btn" onClick={() => input.current?.click()}><Icon name="upload" />{keyState ? 'Choose another key file' : 'Choose key file'}</button>
      <input ref={input} type="file" hidden onChange={(e) => { void take(e.target.files?.[0]); e.target.value = '' }} />
    </div>
  )
}
