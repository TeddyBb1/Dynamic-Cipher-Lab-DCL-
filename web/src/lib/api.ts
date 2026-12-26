/**
 * Client of the local DCL server (docs/web/API_CONTRACT.md). Every cryptographic operation runs in the C# library on the server;
 * nothing cryptographic is computed in this browser. Binary bodies are `key (32 bytes) || data`, so a key never appears in a URL or header.
 */
export const KEY_LENGTH = 32
export const MAX_PLAINTEXT = 64 * 1024 * 1024
export const CONTAINER_OVERHEAD = 112
export const MAX_CONTAINER = MAX_PLAINTEXT + 16 + CONTAINER_OVERHEAD

export type Mode = 'aead' | 'dcl'
export type Aead = 'aes' | 'chacha'

export interface ServerInfo {
  version: string; container_format_version: number; key_schedule_version: number; generator_version: number
  max_plaintext_bytes: number; max_container_bytes: number; container_overhead_bytes: number; max_concurrent_operations: number
  modes: { id: Mode; name: string; recommended: boolean; experimental: boolean }[]
  algorithms: { id: Aead; name: string; supported: boolean }[]
}

export interface SboxMetrics { bijective: boolean; differential_uniformity: number; nonlinearity: number; algebraic_degree: number; fixed_points: number; cycles: number; longest_cycle: number }
export interface Step {
  kind: 'substitute' | 'permute' | 'rotate' | 'mix' | 'xor_round_key'
  table?: number[]; sbox?: SboxMetrics
  map?: number[]
  rotations?: number[]
  matrix?: number[]; diffusion?: { mds: boolean; differential_branch_number: number; linear_branch_number: number }
  subkey_index?: number
}
export interface Profile { generator_version: number; seed_hex: string; fingerprint_sha256: string; canonical_bytes: number; transformation_count: number; rounds: { index: number; steps: Step[] }[] }

export interface HeaderView {
  authenticated: false; format_version: number; mode: Mode; mode_code: number; aead: Aead; aead_code: number; aead_name: string; aead_supported: boolean
  key_schedule_version: number; generator_version: number; payload_length: number; container_length: number
  plaintext_min_length: number; plaintext_max_length: number; salt_hex: string; nonce_hex: string; seed_hex: string; profile?: Profile
}

export interface Timed<T> { value: T; totalMs: number; kernelMs: number | null }

/** A refused request. `code` is the server's stable error code (or a client-side one: offline, cancelled). */
export class ApiError extends Error {
  constructor(public code: string, message: string, public reason?: string, public status = 0) { super(message); this.name = 'ApiError' }
}

const kernel = (r: Response) => { const m = /kernel;dur=([\d.]+)/.exec(r.headers.get('Server-Timing') ?? ''); return m ? Number(m[1]) : null }

/** Reads a response body; an abort or network failure while it arrives becomes an ApiError, never a partial result. */
async function body<T>(read: () => Promise<T>): Promise<T> {
  try { return await read() } catch (e) {
    if ((e as Error).name === 'AbortError') throw new ApiError('cancelled', 'Cancelled. No output was produced.')
    throw new ApiError('offline', 'The connection to the local server was lost; no output was produced.')
  }
}

async function call(path: string, body: Blob | null, signal?: AbortSignal): Promise<{ r: Response; totalMs: number }> {
  const started = performance.now()
  let r: Response
  try {
    r = await fetch(path, {
      method: body ? 'POST' : 'GET', signal, cache: 'no-store', credentials: 'same-origin', redirect: 'error',
      headers: body ? { 'Content-Type': 'application/octet-stream', 'X-DCL-Client': 'web' } : {},
      body,
    })
  } catch (e) {
    if ((e as Error).name === 'AbortError') throw new ApiError('cancelled', 'Cancelled. No output was produced.')
    throw new ApiError('offline', 'The local DCL server is not reachable. Start it with scripts/start-web.ps1 (or start-web.sh).')
  }
  if (!r.ok) {
    let code = 'http_' + r.status, message = `The server answered ${r.status}.`, reason: string | undefined
    try { const j = await r.json(); code = j.error ?? code; message = j.message ?? message; reason = j.reason } catch { /* not JSON */ }
    throw new ApiError(code, message, reason, r.status)
  }
  return { r, totalMs: performance.now() - started }
}

const withKey = (key: Uint8Array, data: Blob) => new Blob([key as BlobPart, data])

export async function info(): Promise<ServerInfo> { return (await (await call('/api/info', null)).r.json()) as ServerInfo }

/** A fresh 32-byte key from the server's CSPRNG. Held only in memory by the page. */
export async function newKey(signal?: AbortSignal): Promise<Uint8Array> {
  const { r } = await call('/api/keys', new Blob([]), signal)
  const key = new Uint8Array(await r.arrayBuffer())
  if (key.length !== KEY_LENGTH) throw new ApiError('bad_key', 'The server returned a key of the wrong length.')
  return key
}

export async function encrypt(key: Uint8Array, file: Blob, mode: Mode, aead: Aead, signal?: AbortSignal): Promise<Timed<Blob>> {
  const started = performance.now()
  const { r } = await call(`/api/encrypt?mode=${mode}&aead=${aead}`, withKey(key, file), signal)
  const value = await body(() => r.blob())
  return { value, totalMs: performance.now() - started, kernelMs: kernel(r) }
}

/** Returns the plaintext only if the server authenticated the whole container first. */
export async function decrypt(key: Uint8Array, container: Blob, signal?: AbortSignal): Promise<Timed<Blob>> {
  const started = performance.now()
  const { r } = await call('/api/decrypt', withKey(key, container), signal)
  const value = await body(() => r.blob())
  return { value, totalMs: performance.now() - started, kernelMs: kernel(r) }
}

export async function verify(key: Uint8Array, container: Blob, signal?: AbortSignal): Promise<Timed<boolean>> {
  const started = performance.now()
  const { r } = await call('/api/verify', withKey(key, container), signal)
  const { authentic } = await body(() => r.json())
  return { value: authentic === true, totalMs: performance.now() - started, kernelMs: kernel(r) }
}

/** Sends only the first 96 bytes and the real length: the header is public and needs no key. */
export async function inspect(container: Blob, signal?: AbortSignal): Promise<HeaderView> {
  const { r } = await call(`/api/inspect?total=${container.size}`, container.slice(0, 96), signal)
  return (await body(() => r.json())) as HeaderView
}

export async function profileFromSeed(seedHex: string): Promise<Profile> { return (await (await call(`/api/profile?seed=${seedHex}`, null)).r.json()) as Profile }
export async function sampleProfile(): Promise<Profile> { return (await (await call('/api/profile/sample', null)).r.json()) as Profile }
