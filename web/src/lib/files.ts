/** File helpers that run in the browser: names, sizes, hashes and downloads. No cryptographic protection is computed here. */

const RESERVED = /^(con|prn|aux|nul|conin\$|conout\$|com[0-9¹²³]|lpt[0-9¹²³])(\..*)?$/i

/** A download name that is safe on Windows, macOS and Linux: no path, no control or reserved characters, no reserved device name, at most 120 characters. */
export function safeName(name: string, fallback = 'file'): string {
  let n = (name.split(/[\\/]/).pop() ?? '')
    .replace(/[\u0000-\u001f\u007f<>:"|?*]/g, '_')
    .replace(/[\u202a-\u202e\u2066-\u2069]/g, '') // bidirectional overrides that disguise extensions
    .trim()
    .replace(/^[.\s]+|[.\s]+$/g, '')
  if (RESERVED.test(n)) n = '_' + n
  if (n.length > 120) {
    const dot = n.lastIndexOf('.')
    const ext = dot > 0 && n.length - dot <= 16 ? n.slice(dot) : ''
    n = Array.from(n.slice(0, 120 - ext.length)).join('').replace(/[\ud800-\udbff]$/, '').replace(/[.\s]+$/, '') + ext // no split surrogate pair or trailing dot
  }
  return n || fallback
}

/** Output name for an encrypted file. */
export const containerName = (input: string) => safeName(input, 'file') + '.dcl'

/** Suggested name for a recovered file: the container name without .dcl (the original name is not stored in the container). */
export function recoveredName(container: string): string {
  const base = safeName(container, 'recovered.dcl')
  const stripped = base.toLowerCase().endsWith('.dcl') ? base.slice(0, -4) : base + '.out'
  return safeName(stripped, 'recovered.bin')
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`
  const units = ['KiB', 'MiB', 'GiB']
  let v = n / 1024, i = 0
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++ }
  return `${v < 10 ? v.toFixed(2) : v < 100 ? v.toFixed(1) : Math.round(v)} ${units[i]}`
}

export const formatMs = (ms: number) => ms < 1000 ? `${ms < 10 ? ms.toFixed(1) : Math.round(ms)} ms` : `${(ms / 1000).toFixed(2)} s`

export async function sha256Hex(blob: Blob): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', await blob.arrayBuffer())
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('')
}

/** Starts a browser download of a blob under a sanitized name. */
export function download(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = safeName(name)
  a.rel = 'noopener'
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 30_000)
}
