/**
 * Roving tabindex + arrow-key support for every [role=radiogroup] made of <button role=radio>.
 * One tab stop per group; Arrow keys move and select (WAI-ARIA radio group pattern).
 */
export function installRadioKeys(): () => void {
  const sync = () => {
    document.querySelectorAll<HTMLElement>('[role="radiogroup"]').forEach((g) => {
      const radios = Array.from(g.querySelectorAll<HTMLElement>('[role="radio"]'))
      const active = radios.find((r) => r.getAttribute('aria-checked') === 'true') ?? radios[0]
      radios.forEach((r) => { const want = r === active ? '0' : '-1'; if (r.getAttribute('tabindex') !== want) r.setAttribute('tabindex', want) })
    })
  }
  const onKey = (e: KeyboardEvent) => {
    const t = e.target as HTMLElement
    if (t?.getAttribute?.('role') !== 'radio') return
    const keys = ['ArrowRight', 'ArrowDown', 'ArrowLeft', 'ArrowUp']
    if (!keys.includes(e.key)) return
    const g = t.closest('[role="radiogroup"]'); if (!g) return
    const radios = Array.from(g.querySelectorAll<HTMLElement>('[role="radio"]:not([disabled])'))
    const i = radios.indexOf(t); const dir = e.key === 'ArrowRight' || e.key === 'ArrowDown' ? 1 : -1
    const next = radios[(i + dir + radios.length) % radios.length]
    e.preventDefault(); next.focus(); next.click()
  }
  const mo = new MutationObserver(sync)
  mo.observe(document.body, { subtree: true, childList: true, attributes: true, attributeFilter: ['aria-checked'] })
  document.addEventListener('keydown', onKey)
  sync()
  return () => { mo.disconnect(); document.removeEventListener('keydown', onKey) }
}
