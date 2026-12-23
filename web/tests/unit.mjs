// Unit tests of the browser-side helpers (safe download names, sizes). Usage: node tests/unit.mjs
import assert from 'node:assert/strict'
import { containerName, formatBytes, recoveredName, safeName } from '../src/lib/files.ts'

const cases = [
  ['report.pdf', 'report.pdf'],
  ['../../etc/passwd', 'passwd'],
  ['C:\\Users\\x\\secret.docx', 'secret.docx'],
  ['a<b>c:d"e|f?g*h.txt', 'a_b_c_d_e_f_g_h.txt'],
  ['con', '_con'], ['NUL.txt', '_NUL.txt'], ['com1.dcl', '_com1.dcl'],
  ['  .hidden.  ', 'hidden'], ['...', 'file'], ['', 'file'],
  ['evil\u202Egpj.exe', 'evilgpj.exe'],
  ['tab\tname\n.txt', 'tab_name_.txt'],
]
for (const [input, want] of cases) assert.equal(safeName(input), want, `safeName(${JSON.stringify(input)})`)
const long = 'x'.repeat(300) + '.jpeg'
assert.equal(safeName(long).length, 120)
assert.ok(safeName(long).endsWith('.jpeg'))
assert.equal(containerName('photo.jpg'), 'photo.jpg.dcl')
assert.equal(containerName('../x'), 'x.dcl')
assert.equal(recoveredName('photo.jpg.dcl'), 'photo.jpg')
assert.equal(recoveredName('PHOTO.JPG.DCL'), 'PHOTO.JPG')
assert.equal(recoveredName('archive'), 'archive.out')
assert.equal(recoveredName('.dcl'), 'dcl.out') // a leading dot is removed first
assert.equal(recoveredName('con.dcl'), '_con')
assert.equal(formatBytes(0), '0 B')
assert.equal(formatBytes(1023), '1023 B')
assert.equal(formatBytes(1024), '1.00 KiB')
assert.equal(formatBytes(64 * 1024 * 1024), '64.0 MiB')
console.log(`unit: ${cases.length + 13} assertions passed`)
assert.equal(safeName('CONIN$'), '_CONIN$')
assert.equal(safeName('com¹.txt'), '_com¹.txt')
const emoji = 'a'.repeat(119) + '😀😀'
assert.ok(!/[\ud800-\udbff]$/.test(safeName(emoji)), 'no lone high surrogate at the end')
assert.ok(!safeName('b'.repeat(119) + '. tail-without-extension-but-very-long').endsWith('.'))
console.log('unit: review nits covered')
