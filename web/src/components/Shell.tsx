import { useEffect } from 'react'
import { installRadioKeys } from '@/lib/radioKeys'
import { ROUTES, useApp, type Route } from '@/state/app'
import { Icon, LogoMark } from './icons'

const LABEL: Record<Route, string> = { files: '/files', profile: '/profile', research: '/research', guide: '/guide' }

/** Where processing happens, stated plainly: the local server, or that it is unreachable. */
function ServerMark() {
  const { server, serverError, recheck } = useApp()
  if (serverError) return <button className="srvmark off" onClick={recheck} title="The local server did not answer. Click to try again."><i aria-hidden />Server offline</button>
  return (
    <span className="srvmark" title="Files are processed in memory by the DCL server on this computer and are not stored.">
      <i aria-hidden className={server ? 'on' : ''} />
      <span>Local server<span className="full"> · {location.host}</span></span>
    </span>
  )
}

export function Shell({ children }: { children: React.ReactNode }) {
  const { route, go, menuOpen, setMenuOpen } = useApp()
  useEffect(() => installRadioKeys(), [])
  // A file dropped outside a drop zone would make the browser open it and leave the page, losing keys and results.
  useEffect(() => { const stop = (e: DragEvent) => e.preventDefault(); addEventListener('dragover', stop); addEventListener('drop', stop); return () => { removeEventListener('dragover', stop); removeEventListener('drop', stop) } }, [])
  useEffect(() => { if (!menuOpen) return; const k = (e: KeyboardEvent) => { if (e.key === 'Escape') setMenuOpen(false) }; addEventListener('keydown', k); return () => removeEventListener('keydown', k) }, [menuOpen, setMenuOpen])
  return (
    <div className="app">
      <a className="skip" href="#main" onClick={(e) => { e.preventDefault(); document.getElementById('main')?.focus() }}>Skip to content</a>
      <header className="bar">
        <a className="brand" href="#/files" onClick={(e) => { e.preventDefault(); go('files') }} aria-label="Dynamic Cipher Lab, files">
          <LogoMark /><span className="word">Dynamic Cipher Lab</span>
        </a>
        <button className="btn sm menu-btn" aria-label="Menu" aria-expanded={menuOpen} aria-controls="routes" onClick={() => setMenuOpen(!menuOpen)}><Icon name="menu" /><span className="t">Menu</span></button>
        <nav aria-label="Main"><ul id="routes" className={`routes${menuOpen ? ' open' : ''}`}>
          {ROUTES.map((r) => <li key={r} className={r === 'profile' ? 'lab-start' : undefined}><a href={`#/${r}`} aria-current={route === r ? 'page' : undefined} onClick={(e) => { e.preventDefault(); go(r) }}>{LABEL[r]}</a></li>)}
        </ul></nav>
        <div className="bar-right"><ServerMark /></div>
      </header>
      <main id="main" className="main" tabIndex={-1}>{children}</main>
    </div>
  )
}
