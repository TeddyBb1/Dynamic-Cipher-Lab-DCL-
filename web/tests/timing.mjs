// End-to-end timing over HTTP against the real server, separated from the cryptographic kernel time the server reports (Server-Timing).
// Usage: node tests/timing.mjs [out.csv]   (server on DCL_BASE). 1 warm-up + 5 measured repetitions per row; medians reported.
import { randomBytes } from 'node:crypto'
import { writeFileSync } from 'node:fs'
import os from 'node:os'
import { BASE } from './lib.mjs'

const H = { 'Content-Type': 'application/octet-stream', 'X-DCL-Client': 'web' }
const key = new Uint8Array(await (await fetch(BASE + 'api/keys', { method: 'POST', headers: H })).arrayBuffer())
const median = (v) => { const s = [...v].sort((a, b) => a - b); return s[s.length >> 1] }
const rows = []
for (const size of [64 * 1024, 1 << 20, 10 << 20, 64 << 20]) {
  const data = randomBytes(size)
  for (const mode of ['aead', 'dcl']) {
    const e2eEnc = [], kEnc = [], e2eDec = [], kDec = []
    let container
    for (let rep = 0; rep < 6; rep++) {
      let t = performance.now()
      const r = await fetch(`${BASE}api/encrypt?mode=${mode}&aead=aes`, { method: 'POST', headers: H, body: Buffer.concat([key, data]) })
      container = Buffer.from(await r.arrayBuffer())
      const te = performance.now() - t
      const ke = Number(/dur=([\d.]+)/.exec(r.headers.get('server-timing'))[1])
      t = performance.now()
      const d = await fetch(`${BASE}api/decrypt`, { method: 'POST', headers: H, body: Buffer.concat([key, container]) })
      const plain = Buffer.from(await d.arrayBuffer())
      const td = performance.now() - t
      const kd = Number(/dur=([\d.]+)/.exec(d.headers.get('server-timing'))[1])
      if (!plain.equals(data)) throw new Error('round trip mismatch')
      if (rep > 0) { e2eEnc.push(te); kEnc.push(ke); e2eDec.push(td); kDec.push(kd) }
    }
    const mib = size / 1048576
    rows.push({ bytes: size, mode, enc_e2e_ms: median(e2eEnc), enc_kernel_ms: median(kEnc), dec_e2e_ms: median(e2eDec), dec_kernel_ms: median(kDec),
      enc_e2e_mib_s: mib / (median(e2eEnc) / 1000), dec_e2e_mib_s: mib / (median(e2eDec) / 1000) })
  }
}
const head = `# ${os.type()} ${os.release()}; ${os.cpus()[0].model}; Node ${process.version} fetch client on the same machine; server ${BASE}; 5 measured repetitions after 1 warm-up, medians`
const cols = Object.keys(rows[0])
const csv = [head, cols.join(','), ...rows.map((r) => cols.map((c) => typeof r[c] === 'number' && !Number.isInteger(r[c]) ? r[c].toFixed(2) : r[c]).join(','))].join('\n') + '\n'
console.log(csv)
if (process.argv[2]) writeFileSync(process.argv[2], csv)
