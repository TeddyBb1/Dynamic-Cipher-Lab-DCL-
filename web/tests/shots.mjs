// Representative screenshots of the integrated application (real server, real fixture files) at desktop, tablet and mobile sizes.
// Usage: node tests/shots.mjs [out dir]   (server running on DCL_BASE, default http://127.0.0.1:5288/)
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { BASE, FIXTURES, VIEWPORTS, launch, newPage } from './lib.mjs'

const out = path.resolve(process.argv[2] ?? path.resolve(import.meta.dirname, '../../docs/web/screenshots'))
mkdirSync(out, { recursive: true })
const tmp = mkdtempSync(path.join(os.tmpdir(), 'dcl-shots-')) // synthetic key and container; removed at the end
const browser = await launch()

async function encryptFlow(page, mode) {
  await page.goto(BASE + '#/files')
  await page.locator('input[type=file]').first().setInputFiles(path.join(FIXTURES, 'document.pdf'))
  if (mode === 'dcl') await page.getByRole('radio', { name: /Experimental DCL-128/ }).click()
  await page.getByRole('button', { name: 'Encrypt', exact: true }).click()
  await page.getByRole('heading', { name: 'Encrypted' }).waitFor()
}

for (const [size, vp] of Object.entries(VIEWPORTS)) {
  const page = await newPage(browser, vp)
  const shot = (name, full = false) => page.screenshot({ path: path.join(out, `${name}-${size}.png`), fullPage: full })

  await page.goto(BASE + '#/files')
  await page.locator('.srvmark i.on').waitFor()
  await shot('01-files-encrypt-empty')

  await encryptFlow(page, 'dcl')
  await shot('02-files-encrypted')

  if (size === 'desktop') {
    const [dl] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Download key' }).click()])
    const keyPath = path.join(tmp, 'document.pdf.key')
    await dl.saveAs(keyPath)
    const [dl2] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: /Download document\.pdf\.dcl/ }).click()])
    const containerPath = path.join(tmp, 'document.pdf.dcl')
    await dl2.saveAs(containerPath)

    await page.getByRole('button', { name: 'Decrypt it now' }).click()
    await page.getByRole('button', { name: 'Decrypt', exact: true }).click()
    await page.getByRole('heading', { name: 'Authenticated and decrypted' }).waitFor()
    await shot('03-files-decrypted')

    await page.getByRole('radio', { name: 'decrypt' }).click()
    await page.locator('input[type=file]').first().setInputFiles(containerPath)
    await page.locator('input[type=file]').nth(1).setInputFiles({ name: 'wrong.key', mimeType: 'application/octet-stream', buffer: Buffer.alloc(32, 7) })
    await page.getByRole('button', { name: 'Decrypt', exact: true }).click()
    await page.getByRole('heading', { name: 'Decryption failed' }).waitFor()
    await shot('04-files-decrypt-failed')

    await page.getByRole('radio', { name: 'inspect' }).click()
    await page.locator('input[type=file]').first().setInputFiles(containerPath)
    await page.getByRole('button', { name: 'Read header' }).click()
    await page.getByText('Unauthenticated.').waitFor()
    await page.locator('.verify-inline input[type=file]').setInputFiles(keyPath)
    await page.getByRole('button', { name: 'Verify', exact: true }).click()
    await page.getByText('Authenticated with this key.').waitFor()
    await shot('05-files-inspect-verified', true)

    await page.getByRole('button', { name: /Open profile/ }).click()
    await page.getByRole('heading', { name: 'Profile' }).waitFor()
    await page.locator('.pchip.op-s').first().click()
    await shot('06-profile-from-container', true)
    await page.locator('.pchip.op-m').first().click()
    await shot('07-profile-mixing')
  } else {
    await page.goto(BASE + '#/profile')
    await page.locator('.pchip').first().waitFor()
    await shot('06-profile', true)
  }

  // A second encryption while the first key was never downloaded: the page keeps it and says so.
  const other = await newPage(browser, vp)
  await encryptFlow(other, 'aead')
  await other.getByRole('radio', { name: 'inspect' }).click()
  await other.getByRole('region', { name: 'Unsaved keys' }).waitFor()
  await other.screenshot({ path: path.join(out, `10-files-unsaved-key-${size}.png`) })
  await other.context().close()

  await page.goto(BASE + '#/research')
  await page.getByRole('heading', { name: 'Research data' }).waitFor()
  await shot('08-research', size !== 'desktop')
  await page.goto(BASE + '#/guide')
  await shot('09-guide', true)
  await page.context().close()
}
await browser.close()
rmSync(tmp, { recursive: true, force: true })
console.log('screenshots written to', out)
