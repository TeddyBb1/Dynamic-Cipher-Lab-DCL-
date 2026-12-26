import { useEffect, useState } from 'react'
import * as api from '@/lib/api'
import { ApiError, type Profile, type Step } from '@/lib/api'
import { Icon, OpGlyph, type StageKind } from '@/components/icons'
import { useApp } from '@/state/app'

const KIND: Record<Step['kind'], { letter: string; cls: string; name: string; glyph?: StageKind }> = {
  substitute: { letter: 'S', cls: 'op-s', name: 'Substitution', glyph: 'substitution' },
  permute: { letter: 'P', cls: 'op-p', name: 'Byte permutation', glyph: 'permutation' },
  rotate: { letter: 'R', cls: 'op-r', name: 'Word rotation', glyph: 'word-rotation' },
  mix: { letter: 'M', cls: 'op-m', name: 'GF(2⁸) column mixing', glyph: 'gf256-mixing' },
  xor_round_key: { letter: 'K', cls: 'op-k', name: 'Round-key XOR' },
}
const hex2 = (n: number) => n.toString(16).padStart(2, '0')

function param(s: Step): string {
  switch (s.kind) {
    case 'substitute': return `DU ${s.sbox!.differential_uniformity} · NL ${s.sbox!.nonlinearity}`
    case 'permute': return s.map!.slice(0, 4).map(hex2).join(' ') + '…'
    case 'rotate': return s.rotations!.map((r) => `${r}`).join(' ')
    case 'mix': return `BN ${s.diffusion!.differential_branch_number}${s.diffusion!.mds ? ' · MDS' : ''}`
    default: return `K[${s.subkey_index}]`
  }
}

export function ProfilePage() {
  const { seed: handed } = useApp()
  const [profile, setProfile] = useState<Profile | null>(null)
  const [source, setSource] = useState<string>('')
  const [seedInput, setSeedInput] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [sel, setSel] = useState<[number, number]>([0, 0])

  const load = async (p: Promise<Profile>, label: string) => {
    setError(null)
    try { const pr = await p; setProfile(pr); setSource(label); setSel([0, 0]); setSeedInput(pr.seed_hex) } catch (e) { setError(e instanceof ApiError ? e.message : 'Could not load the profile.') }
  }
  useEffect(() => { void load(handed ? api.profileFromSeed(handed) : api.sampleProfile(), handed ? 'from the inspected container (unauthenticated seed)' : 'random sample, not used by any file') }, [handed])

  const step = profile?.rounds[sel[0]]?.steps[sel[1]]
  const sboxes = profile?.rounds.flatMap((r) => r.steps).filter((s) => s.kind === 'substitute') ?? []
  const mixes = profile?.rounds.flatMap((r) => r.steps).filter((s) => s.kind === 'mix') ?? []
  const validSeed = /^[0-9a-f]{64}$/i.test(seedInput)

  return (
    <div className="page profile">
      <div className="page-head">
        <h1>Profile</h1>
        <span className="muted small">Lab · public parameters of the experimental DCL-128 layer, computed by the server's Generator V4</span>
      </div>

      <div className="pf-source">
        <label className="field seedfield">
          <span className="label">Seed (32 bytes, hex)</span>
          <span className="keyrow">
            <input className="input" value={seedInput} spellCheck={false} aria-invalid={seedInput.length > 0 && !validSeed} onChange={(e) => setSeedInput(e.target.value.trim())} />
            <button className="btn" disabled={!validSeed} onClick={() => void load(api.profileFromSeed(seedInput.toLowerCase()), 'from the seed entered')}>Show</button>
          </span>
        </label>
        <button className="btn" onClick={() => void load(api.sampleProfile(), 'random sample, not used by any file')}><Icon name="reset" />New random profile</button>
      </div>
      {error && <p className="note err" role="alert">{error}</p>}

      {profile && (
        <>
          <dl className="kv pf-meta">
            <dt>source</dt><dd>{source}</dd>
            <dt>generator</dt><dd>version {profile.generator_version} · {profile.rounds.length} rounds × {profile.rounds[0].steps.length} transformations</dd>
            <dt>fingerprint</dt><dd>SHA-256 of the canonical encoding ({profile.canonical_bytes} bytes): {profile.fingerprint_sha256}</dd>
            <dt>s-boxes</dt><dd>{sboxes.length} · differential uniformity {range(sboxes.map((s) => s.sbox!.differential_uniformity))} · nonlinearity {range(sboxes.map((s) => s.sbox!.nonlinearity))}</dd>
            <dt>mixing</dt><dd>{mixes.length} matrices · {mixes.filter((m) => m.diffusion!.mds).length} MDS · branch number {range(mixes.map((m) => m.diffusion!.differential_branch_number))}</dd>
          </dl>

          <div className="pf">
            <div className="pf-map" role="grid" aria-label="Rounds and transformations">
              {profile.rounds.map((r, ri) => (
                <div className="pf-round" role="row" key={r.index}>
                  <span className="label pf-rl" role="rowheader">R{r.index}</span>
                  {r.steps.map((s, si) => {
                    const k = KIND[s.kind]
                    const on = sel[0] === ri && sel[1] === si
                    return (
                      <button key={si} role="gridcell" className={`pchip ${k.cls}${on ? ' on' : ''}`} aria-pressed={on} aria-label={`Round ${r.index}, step ${si + 1}: ${k.name}`}
                        onClick={() => setSel([ri, si])}
                        onKeyDown={(e) => {
                          const d = { ArrowRight: [0, 1], ArrowLeft: [0, -1], ArrowDown: [1, 0], ArrowUp: [-1, 0] }[e.key]
                          if (!d) return
                          e.preventDefault()
                          const nr = Math.max(0, Math.min(profile.rounds.length - 1, ri + d[0])), ns = Math.max(0, Math.min(r.steps.length - 1, si + d[1]))
                          setSel([nr, ns]); (e.currentTarget.parentElement?.parentElement?.children[nr]?.children[ns + 1] as HTMLElement | undefined)?.focus()
                        }}>
                        <span className="pl">{k.glyph ? <OpGlyph kind={k.glyph} /> : <KeyGlyph />}{k.letter}</span>
                        <small>{param(s)}</small>
                      </button>
                    )
                  })}
                </div>
              ))}
              <div className="pf-legend">{Object.values(KIND).map((k) => <span key={k.letter} className={k.cls}><i>{k.letter}</i>{k.name}</span>)}</div>
            </div>
            {step && <Inspector step={step} round={sel[0] + 1} index={sel[1] + 1} />}
          </div>
        </>
      )}
    </div>
  )
}

function range(v: number[]) { if (!v.length) return '–'; const lo = Math.min(...v), hi = Math.max(...v); return lo === hi ? `${lo}` : `${lo}–${hi}` }

const KeyGlyph = () => <svg viewBox="0 0 12 12" className="opglyph" aria-hidden="true"><g fill="none" stroke="currentColor" strokeWidth="1.6"><circle cx="3.5" cy="6" r="2.3" /><path d="M5.8 6H11M9 6v2.5" /></g></svg>

function Inspector({ step: s, round, index }: { step: Step; round: number; index: number }) {
  const k = KIND[s.kind]
  return (
    <aside className="pf-insp" aria-label="Selected transformation">
      <h2><span className={`opchip ${k.cls}`}>{k.letter}</span>{k.name}</h2>
      <p className="muted mono small">round {round} · step {index}</p>
      {s.kind === 'substitute' && <>
        <p className="small">Each state byte x becomes P[x]. Table read row by row: row = high nibble, column = low nibble.</p>
        <div className="sbox" role="table" aria-label="Substitution table">
          {s.table!.map((v, i) => <span key={i} role="cell" title={`P[${hex2(i)}] = ${hex2(v)}`} className={v === i ? 'fixed' : undefined}>{hex2(v)}</span>)}
        </div>
        <dl className="kv">
          <dt>bijective</dt><dd>{s.sbox!.bijective ? 'yes' : 'no'}</dd>
          <dt>differential uniformity</dt><dd>{s.sbox!.differential_uniformity} <span className="muted">(AES S-box: 4)</span></dd>
          <dt>nonlinearity</dt><dd>{s.sbox!.nonlinearity} <span className="muted">(AES S-box: 112)</span></dd>
          <dt>algebraic degree</dt><dd>{s.sbox!.algebraic_degree}</dd>
          <dt>fixed points</dt><dd>{s.sbox!.fixed_points}{s.sbox!.fixed_points ? ' (outlined)' : ''}</dd>
          <dt>cycles</dt><dd>{s.sbox!.cycles} · longest {s.sbox!.longest_cycle}</dd>
        </dl>
      </>}
      {s.kind === 'permute' && <>
        <p className="small">Output byte i takes input byte p[i].</p>
        <Wiring map={s.map!} />
        <p className="mono small">p = [{s.map!.join(', ')}]</p>
      </>}
      {s.kind === 'rotate' && <>
        <p className="small">Each 32-bit little-endian word w is rotated left by r[w] bits.</p>
        <div className="rots">{s.rotations!.map((r, w) => <div key={w}><span className="label">word {w}</span><div className="rotbar"><i style={{ width: `${(r / 31) * 100}%` }} /></div><span className="mono">{r} bits</span></div>)}</div>
      </>}
      {s.kind === 'mix' && <>
        <p className="small">Each 4-byte column x becomes M·x over GF(2⁸) with polynomial 0x11B.</p>
        <div className="mtx" role="table" aria-label="Matrix M">{s.matrix!.map((v, i) => <span key={i} role="cell">{hex2(v)}</span>)}</div>
        <dl className="kv">
          <dt>MDS</dt><dd>{s.diffusion!.mds ? 'yes (all 69 square submatrices invertible)' : 'no'}</dd>
          <dt>differential branch number</dt><dd>{s.diffusion!.differential_branch_number} <span className="muted">of at most 5</span></dd>
          <dt>linear branch number</dt><dd>{s.diffusion!.linear_branch_number}</dd>
        </dl>
      </>}
      {s.kind === 'xor_round_key' && <p className="small">XOR of the state with subkey K[{s.subkey_index}]. Subkeys are derived from the master key with HKDF (key schedule version 1). They are secret, so they are never computed for or sent to this page.</p>}
      <p className="hint">Values come from the C# library. Metrics describe this table or matrix alone and are not a security assessment of the construction.</p>
    </aside>
  )
}

function Wiring({ map }: { map: number[] }) {
  const x = (i: number) => 8 + i * 17
  return (
    <svg className="wiring" viewBox="0 0 284 96" role="img" aria-label="Permutation wiring: inputs on top, outputs below">
      {map.map((src, i) => <line key={i} x1={x(src)} y1={14} x2={x(i)} y2={82} />)}
      {map.map((_, i) => <g key={'n' + i}><rect x={x(i) - 6} y={2} width={12} height={12} /><rect x={x(i) - 6} y={82} width={12} height={12} /><text x={x(i)} y={92} textAnchor="middle">{i.toString(16)}</text><text x={x(i)} y={12} textAnchor="middle">{i.toString(16)}</text></g>)}
    </svg>
  )
}
