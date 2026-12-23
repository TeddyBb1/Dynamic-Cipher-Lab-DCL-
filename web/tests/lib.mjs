// Shared helpers of the M11 browser tests. Headless Chrome via Playwright; the real server must be running (scripts/start-web.*).
import { chromium } from 'playwright'
import path from 'node:path'

export const BASE = process.env.DCL_BASE ?? 'http://127.0.0.1:5288/'
export const FIXTURES = path.resolve(import.meta.dirname, '../../tests/fixtures')
export const VIEWPORTS = { desktop: [1440, 900], tablet: [768, 1024], mobile: [390, 844] }
export const launch = () => chromium.launch({ channel: 'chrome', headless: true })

export async function newPage(browser, [w, h] = VIEWPORTS.desktop) {
  const context = await browser.newContext({ viewport: { width: w, height: h }, acceptDownloads: true })
  const page = await context.newPage()
  page.errors = []
  page.requests = []
  page.on('console', (m) => { if (m.type() === 'error') page.errors.push('console: ' + m.text()) })
  page.on('pageerror', (e) => page.errors.push('pageerror: ' + e.message))
  page.on('request', (r) => page.requests.push({ url: r.url(), method: r.method(), headers: r.headers() }))
  return page
}

/** PASS/FAIL collector; a failing check never stops the suite. */
export function reporter() {
  const rows = []
  return {
    rows,
    check(id, cond, detail = '') { rows.push({ status: cond ? 'PASS' : 'FAIL', id, detail }) },
    async step(id, fn) { try { await fn() } catch (e) { rows.push({ status: 'FAIL', id, detail: 'exception: ' + String(e.message || e).split('\n')[0] }) } },
  }
}
