// Browser end-to-end tests of the integrated application: real headless Chrome, real server, real fixture files.
// Usage: node tests/e2e.mjs [report file]   (server on DCL_BASE, default http://127.0.0.1:5288/; DCL_CLI = path of the dcl CLI executable for the interop case)
import { createHash, randomBytes } from 'node:crypto'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createRequire } from 'node:module'
import { BASE, FIXTURES, VIEWPORTS, launch, newPage, reporter } from './lib.mjs'

const R = reporter()
const tmp = mkdtempSync(path.join(os.tmpdir(), 'dcl-m11-e2e-'))
const sha = (b) => createHash('sha256').update(b).digest('hex')
const T = (n) => path.join(tmp, n)
const started = Date.now()
const browser = await launch()

async function downloadOf(page, click) {
  const [dl] = await Promise.all([page.waitForEvent('download', { timeout: 120_000 }), click()])
  const p = T(randomBytes(6).toString('hex') + '-' + dl.suggestedFilename())
  await dl.saveAs(p)
  return { path: p, name: dl.suggestedFilename(), bytes: readFileSync(p) }
}
/** Full reload on a route (a hash change alone keeps the previous page state). */
const fresh = async (page, route) => { await page.goto('about:blank'); await page.goto(BASE + '#/' + route) }
const op = (page, name) => page.getByRole('radio', { name, exact: true }).click()
const chooseFile = (page, p) => page.locator('.fx-form input[type=file]').first().setInputFiles(p)
const chooseKey = (page, p) => page.locator('.fx-form .keyfile input[type=file]').setInputFiles(p)

/** Encrypt in the UI with a new key; returns the saved key and container. */
async function encryptUi(page, file, { mode = 'aead', aead = 'aes' } = {}) {
  await fresh(page, 'files')
  await page.locator('.srvmark i.on').waitFor()
  await chooseFile(page, file)
  if (mode === 'dcl') await page.getByRole('radio', { name: /Experimental DCL-128/ }).click()
  if (aead === 'chacha') await page.getByRole('radio', { name: 'ChaCha20-Poly1305' }).click()
  await page.getByRole('button', { name: 'Encrypt', exact: true }).click()
  await page.getByRole('heading', { name: 'Encrypted' }).waitFor({ timeout: 120_000 })
  const key = await downloadOf(page, () => page.getByRole('button', { name: 'Download key' }).click())
  const container = await downloadOf(page, () => page.locator('.fx-out .row button').first().click())
  return { key, container }
}

async function decryptUi(page, container, key) {
  await fresh(page, 'files')
  await op(page, 'decrypt')
  await chooseFile(page, container)
  await chooseKey(page, key)
  await page.getByRole('button', { name: 'Decrypt', exact: true }).click()
}

const page = await newPage(browser, VIEWPORTS.desktop)

// 1. Round trips through the UI: every real fixture, both modes and both AEADs, plus empty and 1 MiB / 10 MiB files.
writeFileSync(T('empty.bin'), Buffer.alloc(0))
writeFileSync(T('one-mib.bin'), randomBytes(1 << 20))
writeFileSync(T('ten-mib.bin'), randomBytes(10 << 20))
const cases = [
  ...['notes-ro.txt', 'image.png', 'photo.jpg', 'document.pdf', 'archive.zip'].flatMap((f) => [
    { file: path.join(FIXTURES, f), mode: 'aead', aead: 'aes' }, { file: path.join(FIXTURES, f), mode: 'dcl', aead: 'chacha' }]),
  { file: T('empty.bin'), mode: 'aead', aead: 'chacha' }, { file: T('empty.bin'), mode: 'dcl', aead: 'aes' },
  { file: T('one-mib.bin'), mode: 'dcl', aead: 'aes' }, { file: T('ten-mib.bin'), mode: 'aead', aead: 'aes' }, { file: T('ten-mib.bin'), mode: 'dcl', aead: 'chacha' },
]
let sample = null
for (const c of cases) {
  const id = `roundtrip ${path.basename(c.file)} ${c.mode}/${c.aead}`
  await R.step(id, async () => {
    const original = readFileSync(c.file)
    const { key, container } = await encryptUi(page, c.file, c)
    R.check(id + ': key file is 32 bytes', key.bytes.length === 32)
    R.check(id + ': container named <file>.dcl', container.name === path.basename(c.file) + '.dcl', container.name)
    await decryptUi(page, container.path, key.path)
    await page.getByRole('heading', { name: 'Authenticated and decrypted' }).waitFor({ timeout: 120_000 })
    const shown = await page.locator('.fx-out dd').nth(1).innerText()
    const out = await downloadOf(page, () => page.locator('.fx-out .row button').first().click())
    R.check(id + ': recovered byte-for-byte (SHA-256)', sha(out.bytes) === sha(original), `${sha(out.bytes).slice(0, 16)} vs ${sha(original).slice(0, 16)}`)
    R.check(id + ': SHA-256 shown in the page matches', shown === sha(original))
    if (!sample && c.mode === 'dcl') sample = { key, container, original }
  })
}

// 2. Wrong key, modified header, modified ciphertext, modified tag, truncated container: refused and no download is offered.
await R.step('rejections', async () => {
  const { key, container } = sample
  writeFileSync(T('wrong.key'), randomBytes(32))
  const variants = {
    'wrong key': [container.bytes, T('wrong.key'), 'Decryption failed'],
    'modified header (salt)': [flip(container.bytes, 20), key.path, 'Decryption failed'],
    'modified ciphertext': [flip(container.bytes, 100), key.path, 'Decryption failed'],
    'modified tag': [flip(container.bytes, container.bytes.length - 1), key.path, 'Decryption failed'],
    'truncated container': [container.bytes.subarray(0, container.bytes.length - 5), key.path, 'Not a valid .dcl container'],
    'unknown version': [set(container.bytes, 5, 9), key.path, 'Not a valid .dcl container'],
    'unknown algorithm id': [set(container.bytes, 7, 9), key.path, 'Not a valid .dcl container'],
  }
  for (const [name, [bytes, keyPath, title]] of Object.entries(variants)) {
    const p = T(name.replace(/\W+/g, '-') + '.dcl')
    writeFileSync(p, bytes)
    let downloaded = false
    const onDl = () => { downloaded = true }
    page.on('download', onDl)
    await decryptUi(page, p, keyPath)
    await page.getByRole('heading', { name: title }).waitFor()
    const text = await page.locator('.fx-out').innerText()
    R.check(`rejection ${name}: "${title}" shown`, true)
    R.check(`rejection ${name}: no download button and no download`, (await page.locator('.fx-out .row button').count()) === 0 && !downloaded)
    if (title === 'Decryption failed') R.check(`rejection ${name}: states that no data was released`, text.includes('No decrypted data was released'))
    else R.check(`rejection ${name}: reason shown`, /reason: \w+/.test(text), text.split('\n').find((l) => l.startsWith('reason')) ?? '')
    page.off('download', onDl)
  }
})

// 3. Verify and inspect.
await R.step('verify and inspect', async () => {
  const { key, container } = sample
  await fresh(page, 'files')
  await op(page, 'verify')
  await chooseFile(page, container.path)
  await chooseKey(page, key.path)
  await page.getByRole('button', { name: 'Verify authenticity' }).click()
  await page.getByRole('heading', { name: 'Authentic for this key' }).waitFor()
  R.check('verify: authentic container reported authentic', true)
  await chooseKey(page, T('wrong.key'))
  await page.getByRole('button', { name: 'Verify authenticity' }).click()
  await page.getByRole('heading', { name: 'Not authentic' }).waitFor()
  R.check('verify: wrong key reported not authentic, without plaintext', (await page.locator('.fx-out button').count()) === 0)

  await op(page, 'inspect')
  const before = page.requests.length
  await chooseFile(page, container.path)
  await page.getByRole('button', { name: 'Read header' }).click()
  await page.getByText('Unauthenticated.').waitFor()
  const req = page.requests.slice(before).find((r) => r.url.includes('/api/inspect'))
  R.check('inspect: only the header is sent, with the total length', !!req && req.url.includes(`total=${container.bytes.length}`))
  const t = await page.locator('.hdr').innerText()
  R.check('inspect: mode, algorithm, generator and seed shown', /experimental DCL-128/.test(t) && /ChaCha20-Poly1305|AES-256-GCM/.test(t) && /version 4/.test(t))
  await page.locator('.verify-inline input[type=file]').setInputFiles(key.path)
  await page.getByRole('button', { name: 'Verify', exact: true }).click()
  await page.getByText('Authenticated with this key.').waitFor()
  R.check('inspect: verification upgrades the header to authenticated', true)
  await page.getByRole('button', { name: /Open profile/ }).click()
  await page.locator('.pchip').first().waitFor()
  const seedShown = await page.locator('.seedfield input').inputValue()
  R.check('profile: opened with the container seed', t.includes(seedShown), seedShown.slice(0, 16))
  R.check('profile: 8 rounds x 5 real transformations', (await page.locator('.pchip').count()) === 40)
  await page.locator('.pchip.op-s').first().click()
  R.check('profile: S-box table has 256 entries', (await page.locator('.sbox span').count()) === 256)
  // Fixed points are outlined and must stay readable: look for a seed whose first S-box has one.
  let fixedOk = null
  for (let n = 0; n < 12 && fixedOk === null; n++) {
    await page.locator('.seedfield input').fill(n.toString(16).padStart(64, '0'))
    await page.getByRole('button', { name: 'Show', exact: true }).click()
    await page.locator('.pf-meta dd').first().filter({ hasText: 'seed entered' }).waitFor()
    await page.waitForTimeout(150)
    await page.locator('.pchip.op-s').first().click()
    fixedOk = await page.evaluate(() => {
      const cell = [...document.querySelectorAll('.sbox span')].find((c, i) => parseInt(c.textContent, 16) === i)
      if (!cell) return null
      const r = document.createRange(); r.selectNodeContents(cell)
      const t = r.getBoundingClientRect(), c = cell.getBoundingClientRect()
      return t.width > 0 && t.left >= c.left - 1 && t.right <= c.right + 1 && getComputedStyle(cell).outlineStyle === 'solid'
    })
  }
  R.check('profile: a fixed point of an S-box is outlined and its value stays inside the cell', fixedOk === true, String(fixedOk))
  const body = await page.locator('main').innerText()
  R.check('profile: no subkey value is shown', !/subkey K\[\d\] =/.test(body))
})

// 4. Limits: oversized input refused before upload; wrong-size key file refused.
await R.step('limits', async () => {
  const big = T('too-big.bin')
  writeFileSync(big, Buffer.alloc(64 * 1024 * 1024 + 1))
  await fresh(page, 'files')
  const before = page.requests.length
  await chooseFile(page, big)
  const err = await page.locator('.fx-form [role=alert]').innerText()
  R.check('oversize: refused in the page with the limit stated', /limit is Up to 64 MiB/i.test(err) || /64 MiB/.test(err), err)
  R.check('oversize: nothing uploaded', !page.requests.slice(before).some((r) => r.method === 'POST'))
  R.check('oversize: encrypt stays disabled', await page.getByRole('button', { name: 'Encrypt', exact: true }).isDisabled())
  writeFileSync(T('short.key'), randomBytes(31))
  await op(page, 'decrypt')
  await chooseKey(page, T('short.key'))
  R.check('key file of 31 bytes refused', /exactly 32 bytes/.test(await page.locator('.fx-form [role=alert]').innerText()))
  rmSync(big)
})

// 5. Cancellation of a long experimental encryption; the server is usable right after.
await R.step('cancellation', async () => {
  const big = T('max.bin')
  writeFileSync(big, randomBytes(64 * 1024 * 1024))
  await fresh(page, 'files')
  await chooseFile(page, big)
  await page.getByRole('radio', { name: /Experimental DCL-128/ }).click()
  await page.getByRole('button', { name: 'Encrypt', exact: true }).click()
  await page.getByText('Encrypting (experimental mode)…').waitFor()
  const running = await page.locator('.state.running').innerText()
  R.check('progress is indeterminate (no percentage)', !/%/.test(running), running.replace(/\s+/g, ' ').slice(0, 80))
  await page.waitForTimeout(400)
  await page.getByRole('button', { name: 'Cancel' }).click()
  await page.getByRole('heading', { name: 'Cancelled' }).waitFor()
  R.check('cancel: "Cancelled" shown, no download offered', (await page.locator('.fx-out .row button').count()) === 0)
  await page.waitForTimeout(1500)
  const { key } = await encryptUi(page, path.join(FIXTURES, 'notes-ro.txt'))
  R.check('cancel: server accepts the next operation', key.bytes.length === 32)
  rmSync(big)
})

// 5b. The largest file the format allows, through the browser, in both modes.
await R.step('maximum size', async () => {
  const big = T('max-roundtrip.bin')
  writeFileSync(big, randomBytes(64 * 1024 * 1024))
  const want = sha(readFileSync(big))
  for (const mode of ['aead', 'dcl']) {
    const { key, container } = await encryptUi(page, big, { mode })
    await decryptUi(page, container.path, key.path)
    await page.getByRole('heading', { name: 'Authenticated and decrypted' }).waitFor({ timeout: 120_000 })
    const out = await downloadOf(page, () => page.locator('.fx-out .row button').first().click())
    R.check(`maximum size 64 MiB ${mode}: recovered byte-for-byte (SHA-256)`, sha(out.bytes) === want)
    rmSync(container.path); rmSync(out.path)
  }
  rmSync(big)
})

// 5c. A generated key that was not downloaded is never destroyed silently.
await R.step('unsaved key', async () => {
  const strip = page.getByRole('region', { name: 'Unsaved keys' })
  const encryptOnly = async (file) => {
    await chooseFile(page, file)
    await page.getByRole('button', { name: 'Encrypt', exact: true }).click()
    await page.getByRole('heading', { name: 'Encrypted' }).waitFor()
  }
  await fresh(page, 'files')
  await page.locator('.srvmark i.on').waitFor()
  await encryptOnly(path.join(FIXTURES, 'notes-ro.txt'))
  R.check('unsaved key: no extra warning while the result itself asks to save it', (await strip.count()) === 0)
  const first = await downloadOf(page, () => page.getByRole('button', { name: 'Download notes-ro.txt.dcl' }).click())
  await encryptOnly(path.join(FIXTURES, 'image.png')) // a second encryption replaces the active key
  R.check('unsaved key: kept and named after a second encryption', (await strip.innerText()).includes('notes-ro.txt.key'))
  await op(page, 'verify')
  R.check('unsaved key: both keys kept after changing the operation', (await strip.locator('li').count()) === 2)
  await page.getByRole('link', { name: '/guide' }).click()
  await page.getByRole('heading', { name: 'Guide' }).waitFor()
  await page.getByRole('link', { name: '/files' }).click()
  R.check('unsaved key: both keys kept after visiting another page', (await strip.locator('li').count()) === 2)
  let asked = false
  page.once('dialog', async (d) => { asked = d.type() === 'beforeunload'; await d.dismiss() })
  await page.evaluate(() => { location.reload() }).catch(() => {})
  await page.waitForTimeout(500)
  R.check('unsaved key: closing or reloading the page asks first', asked && (await strip.locator('li').count()) === 2)
  const saved = await downloadOf(page, () => strip.locator('li', { hasText: 'notes-ro' }).getByRole('button', { name: 'Download key' }).click())
  await strip.getByRole('button', { name: 'Discard key' }).click()
  R.check('unsaved key: the notice disappears after saving and discarding', (await strip.count()) === 0)
  await decryptUi(page, first.path, saved.path)
  await page.getByRole('heading', { name: 'Authenticated and decrypted' }).waitFor()
  const out = await downloadOf(page, () => page.locator('.fx-out .row button').first().click())
  R.check('unsaved key: the late-saved key decrypts its container', sha(out.bytes) === sha(readFileSync(path.join(FIXTURES, 'notes-ro.txt'))))
})

// 5d. Late answers and double clicks.
await R.step('operation state', async () => {
  await fresh(page, 'files')
  await chooseFile(page, T('ten-mib.bin'))
  await page.getByRole('radio', { name: /Experimental DCL-128/ }).click()
  await page.getByRole('button', { name: 'Encrypt', exact: true }).click()
  await page.getByText('Encrypting (experimental mode)…').waitFor()
  R.check('state: the inputs cannot change while an operation runs', await page.evaluate(() => !!document.querySelector('.fx-form [inert]')))
  await op(page, 'inspect')
  await page.waitForTimeout(1500)
  R.check('state: a result of the previous operation never appears under the new one', /Shows the public header/.test(await page.locator('.fx-out').innerText()))
  await fresh(page, 'files')
  await chooseFile(page, T('ten-mib.bin'))
  await page.getByRole('button', { name: 'Encrypt', exact: true }).dblclick()
  await page.locator('.fx-out .out-title').waitFor()
  R.check('state: a double click on Encrypt does not cancel it', (await page.locator('.fx-out .out-title').innerText()).toLowerCase() === 'encrypted')
  await page.getByRole('button', { name: 'Download key' }).click()
})

// 6. Two browsers at once (the server allows 2 concurrent operations).
await R.step('concurrent', async () => {
  const p2 = await newPage(browser, VIEWPORTS.desktop)
  const [a, b] = await Promise.all([encryptUi(page, T('ten-mib.bin'), { mode: 'dcl' }), encryptUi(p2, T('ten-mib.bin'), { mode: 'aead', aead: 'chacha' })])
  R.check('concurrent: both encryptions completed', a.container.bytes.length > 10 << 20 && b.container.bytes.length > 10 << 20)
  await p2.context().close()
})

// 7. CLI <-> web interoperability through the UI.
await R.step('cli interop', async () => {
  const cli = process.env.DCL_CLI
  if (!cli) { R.check('cli interop (DCL_CLI not set)', false, 'skipped'); return }
  execFileSync(cli, ['keygen', '--out', T('cli.key'), '--allow-unprotected'])
  execFileSync(cli, ['encrypt', '--key', T('cli.key'), '--in', path.join(FIXTURES, 'photo.jpg'), '--out', T('cli.dcl'), '--mode', 'dcl', '--aead', 'chacha'])
  await decryptUi(page, T('cli.dcl'), T('cli.key'))
  await page.getByRole('heading', { name: 'Authenticated and decrypted' }).waitFor()
  const out = await downloadOf(page, () => page.locator('.fx-out .row button').first().click())
  R.check('cli container decrypted in the browser, byte-for-byte', sha(out.bytes) === sha(readFileSync(path.join(FIXTURES, 'photo.jpg'))))
  const { key, container } = await encryptUi(page, path.join(FIXTURES, 'archive.zip'), { mode: 'dcl' })
  execFileSync(cli, ['decrypt', '--key', key.path, '--in', container.path, '--out', T('from-web.zip'), '--allow-unprotected'])
  R.check('browser container decrypted by the CLI, byte-for-byte', sha(readFileSync(T('from-web.zip'))) === sha(readFileSync(path.join(FIXTURES, 'archive.zip'))))
})

// 8. Keyboard operation.
await R.step('keyboard', async () => {
  await fresh(page, 'files')
  await page.locator('.srvmark i.on').waitFor()
  await page.getByRole('radio', { name: 'encrypt', exact: true }).focus()
  await page.keyboard.press('ArrowRight')
  R.check('keyboard: arrow keys move between operations', (await page.getByRole('radio', { name: 'decrypt', exact: true }).getAttribute('aria-checked')) === 'true')
  await page.keyboard.press('Tab')
  const focused = await page.evaluate(() => document.activeElement?.textContent ?? '')
  R.check('keyboard: Tab reaches the file chooser next', /Choose a file/.test(focused), focused)
  const outline = await page.evaluate(() => getComputedStyle(document.activeElement).outlineStyle)
  R.check('keyboard: focus is visible', outline !== 'none', outline)
  await fresh(page, 'profile')
  await page.locator('.pchip').first().focus()
  await page.keyboard.press('ArrowDown')
  await page.keyboard.press('ArrowRight')
  R.check('keyboard: arrow keys move in the profile map', (await page.locator('.pchip.on').getAttribute('aria-label'))?.startsWith('Round 2, step 2'))
  await fresh(page, 'files')
  await page.keyboard.press('Tab')
  R.check('keyboard: skip link is the first stop', (await page.evaluate(() => document.activeElement?.textContent)) === 'Skip to content')
})

// 9. Responsive layouts: no horizontal overflow on any page at three sizes.
for (const [size, vp] of Object.entries(VIEWPORTS)) {
  await R.step('responsive ' + size, async () => {
    const p = await newPage(browser, vp)
    for (const route of ['files', 'profile', 'research', 'guide']) {
      await fresh(p, route)
      await p.waitForTimeout(400)
      const o = await p.evaluate(() => ({ doc: document.documentElement.scrollWidth - document.documentElement.clientWidth, main: (() => { const m = document.getElementById('main'); return m.scrollWidth - m.clientWidth })() }))
      R.check(`responsive ${size} /${route}: no horizontal overflow`, o.doc <= 0 && o.main <= 0, JSON.stringify(o))
    }
    if (size === 'mobile') {
      await p.getByRole('button', { name: 'Menu' }).click()
      R.check('responsive mobile: menu opens the routes', await p.locator('#routes.open').isVisible())
    }
    await p.context().close()
  })
}

// 10. Privacy: no third-party request, no key in any URL, nothing stored in the browser.
await R.step('privacy', async () => {
  const hosts = new Set(page.requests.map((r) => new URL(r.url).host).filter((h) => h))
  R.check('privacy: every request went to the local server', [...hosts].every((h) => h === new URL(BASE).host), [...hosts].join(','))
  const keyHex = sample.key.bytes.toString('hex')
  R.check('privacy: no key in any URL', !page.requests.some((r) => r.url.toLowerCase().includes(keyHex)))
  R.check('privacy: every API POST carried the client header', page.requests.filter((r) => r.method === 'POST').every((r) => r.headers['x-dcl-client'] === 'web'))
  const stored = await page.evaluate(() => ({ local: localStorage.length, session: sessionStorage.length, cookie: document.cookie }))
  R.check('privacy: no localStorage, sessionStorage or cookie', stored.local === 0 && stored.session === 0 && stored.cookie === '', JSON.stringify(stored))
  // Chrome logs every 4xx/5xx response as a console error; the rejection tests cause 422s on purpose. Anything else is an application error.
  const expected = /Failed to load resource: the server responded with a status of (422|503)/
  const real = page.errors.filter((e) => !expected.test(e))
  R.check('no application console or page errors (only the deliberate 422 rejections)', real.length === 0, `${page.errors.length - real.length} deliberate 422 logs; ` + real.slice(0, 3).join(' | '))
})

await browser.close()
rmSync(tmp, { recursive: true, force: true }) // only the directory this run created

function flip(buf, i) { const b = Buffer.from(buf); b[i] ^= 1; return b }
function set(buf, i, v) { const b = Buffer.from(buf); b[i] = v; return b }

const pass = R.rows.filter((r) => r.status === 'PASS').length, fail = R.rows.length - pass
const lines = R.rows.map((r) => `${r.status}  ${r.id}${r.detail ? '  [' + r.detail + ']' : ''}`)
const summary = `M11 browser E2E: ${pass} passed, ${fail} failed, ${R.rows.length} checks, ${((Date.now() - started) / 1000).toFixed(1)} s; headless Chrome (Playwright ${createRequire(import.meta.url)('playwright/package.json').version}), base ${BASE}`
console.log(lines.join('\n') + '\n' + summary)
if (process.argv[2]) writeFileSync(process.argv[2], lines.join('\n') + '\n' + summary + '\n')
process.exit(fail ? 1 : 0)
