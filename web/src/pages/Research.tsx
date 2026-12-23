import data from '@/data/research.json'

const SIZES: Record<number, string> = { 65536: '64 KiB', 1048576: '1 MiB', 10485760: '10 MiB', 67108864: '64 MiB' }
const f = (v: number | null) => v === null ? '–' : v >= 100 ? Math.round(v).toLocaleString('en-US') : v.toFixed(v < 10 ? 2 : 1)
type Row = (typeof data.throughput)[number]

export function Research() {
  const v4 = data.avalanche[0]
  return (
    <div className="page research">
      <div className="page-head">
        <h1>Research data</h1>
        <span className="precomp">Precomputed · M09 and M10 · not measured by this page</span>
      </div>
      <p className="lede">{data.note} Statistical diagnostics describe behaviour; they are not evidence of cryptographic security.</p>

      <section className="section">
        <h2 className="h2">Avalanche by round</h2>
        <p className="small muted">Mean number of output bits that change when one input bit is flipped; 64 of 128 is ideal. Median over instances, with minimum and maximum. M1 flags = instances over the pre-registered strict-avalanche threshold. Source: M09, 256 V4 study instances (128 profiles × 2 keys), 32 AES-128 keys, 16 instances per weakened control.</p>
        <div className="tblwrap">
          <table className="data">
            <thead><tr><th scope="col">Configuration</th>{v4.rounds.map((r) => <th key={r.round} scope="col">R{r.round}</th>)}<th scope="col">R9</th><th scope="col">R10</th></tr></thead>
            <tbody>
              {data.avalanche.map((c) => (
                <tr key={c.config}>
                  <th scope="row">{c.config}</th>
                  {Array.from({ length: 10 }, (_, i) => c.rounds[i]).map((r, i) => r
                    ? <td key={i} title={`min ${r.weight_min} · max ${r.weight_max} · M1 flagged ${r.flagged_m1}/${r.instances}`}>
                        <span className="cellbar"><i style={{ width: `${Math.min(100, (r.weight_median / 64) * 100)}%` }} /></span>
                        <span className="mono">{r.weight_median.toFixed(1)}</span>
                        <small className={r.flagged_m1 ? 'flag' : 'clean'}>{r.flagged_m1}/{r.instances}</small>
                      </td>
                    : <td key={i} className="na">–</td>)}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="small muted">The slide control reaches full avalanche while being structurally weak: it is the case these diagnostics miss (M09 verdict “missed”).</p>
      </section>

      <section className="section">
        <h2 className="h2">Throughput</h2>
        <p className="small muted">Median MiB/s of the library alone (no browser, no HTTP), steady state after warm-up. DCL = experimental mode 2; the AES and ChaCha columns are standard mode 1. Source: M10 benchmark CSVs.</p>
        {(['windows', 'linux'] as const).map((sys) => (
          <div className="tblwrap" key={sys}>
            <table className="data tp">
              <caption>{sys === 'windows' ? 'Windows 11' : 'Ubuntu 22.04 (WSL2)'}</caption>
              <thead>
                <tr><th scope="col" rowSpan={2}>Size</th><th scope="colgroup" colSpan={2}>DCL encrypt</th><th scope="colgroup" colSpan={2}>DCL decrypt</th><th scope="colgroup" colSpan={2}>AES-256-GCM</th><th scope="colgroup" colSpan={2}>ChaCha20-Poly1305</th></tr>
                <tr><th scope="col">M09</th><th scope="col">M10</th><th scope="col">M09</th><th scope="col">M10</th><th scope="col">enc</th><th scope="col">dec</th><th scope="col">enc</th><th scope="col">dec</th></tr>
              </thead>
              <tbody>
                {data.throughput.filter((r: Row) => r.system === sys).map((r: Row) => (
                  <tr key={r.bytes}>
                    <th scope="row">{SIZES[r.bytes]}</th>
                    <td>{f(r.dcl_encrypt_m09)}</td><td><b>{f(r.dcl_encrypt_m10)}</b></td><td>{f(r.dcl_decrypt_m09)}</td><td><b>{f(r.dcl_decrypt_m10)}</b></td>
                    <td>{f(r.aes_encrypt_m10)}</td><td>{f(r.aes_decrypt_m10)}</td><td>{f(r.chacha_encrypt_m10)}</td><td>{f(r.chacha_decrypt_m10)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ))}
        <p className="small muted">M09 did not run the 64 MiB size for the reference implementation (–). The Files page shows the time of each real operation, end to end and inside the library.</p>
      </section>

      <section className="section">
        <h2 className="h2">Do the diagnostics catch weakened designs?</h2>
        <div className="tblwrap">
          <table className="data">
            <thead><tr><th scope="col">Metric</th>{Object.keys(data.verdicts.M1).map((k) => <th key={k} scope="col">{k}</th>)}</tr></thead>
            <tbody>{Object.entries(data.verdicts).map(([m, v]) => <tr key={m}><th scope="row">{m}</th>{Object.keys(data.verdicts.M1).map((k) => <td key={k} className={`v-${(v as Record<string, string>)[k]}`}>{(v as Record<string, string>)[k] ?? '–'}</td>)}</tr>)}</tbody>
          </table>
        </div>
        <p className="small muted">M1 strict avalanche, M2 never-flipping bits, M3 output balance, M4 integral zero-sums, M5 linearity, M6 round commutation. v4-1 to v4-3 = V4 truncated to 1 to 3 rounds. Definitions: docs/crypto/M09_EXPERIMENTAL_PROTOCOL.md.</p>
      </section>
    </div>
  )
}
