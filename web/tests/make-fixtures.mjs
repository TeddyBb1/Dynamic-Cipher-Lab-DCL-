// Builds the real fixture files of the M11 tests (run once; the results are committed in tests/fixtures).
// PDF, PNG and JPEG are produced by headless Chrome itself, so they are genuine files of those formats; the ZIP by Python's zipfile.
import { chromium } from 'playwright'
import { execFileSync } from 'node:child_process'
import { writeFileSync } from 'node:fs'
import path from 'node:path'

const out = path.resolve(import.meta.dirname, '../../tests/fixtures')
const text = 'Ședința de laborator: fișierul conține diacritice românești (ăâîșț ĂÂÎȘȚ) și text simplu.\n'.repeat(40)
writeFileSync(path.join(out, 'notes-ro.txt'), text, 'utf8')
const html = `<!doctype html><meta charset="utf-8"><body style="margin:0;font:16px Georgia;background:#e3e7e4">
<div style="padding:24px"><h1>DCL synthetic fixture</h1><p>${text.slice(0, 400)}</p>
<svg width="360" height="120">${Array.from({ length: 24 }, (_, i) => `<rect x="${i * 15}" y="${(i * 37) % 80}" width="13" height="40" fill="hsl(${i * 15},60%,45%)"/>`).join('')}</svg></div>`
const browser = await chromium.launch({ channel: 'chrome', headless: true })
const page = await browser.newPage({ viewport: { width: 480, height: 360 } })
await page.setContent(html)
await page.screenshot({ path: path.join(out, 'image.png'), type: 'png' })
await page.screenshot({ path: path.join(out, 'photo.jpg'), type: 'jpeg', quality: 85 })
await page.pdf({ path: path.join(out, 'document.pdf'), format: 'A5' })
await browser.close()
execFileSync('python', ['-I', '-c', `import zipfile,sys,os
d=sys.argv[1]
with zipfile.ZipFile(os.path.join(d,'archive.zip'),'w',zipfile.ZIP_DEFLATED) as z:
    for n in ('notes-ro.txt','image.png','document.pdf'): z.write(os.path.join(d,n),n)
z=zipfile.ZipFile(os.path.join(d,'archive.zip')); assert z.testzip() is None`, out])
console.log('fixtures written to', out)
