import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react'
import { info, type ServerInfo } from '@/lib/api'

export type Route = 'files' | 'profile' | 'research' | 'guide'
export const ROUTES: Route[] = ['files', 'profile', 'research', 'guide']

interface Ctx {
  route: Route; go: (r: Route) => void
  menuOpen: boolean; setMenuOpen: (b: boolean) => void
  server: ServerInfo | null; serverError: boolean; recheck: () => void
  /** A profile seed handed from Inspect to the profile view (public data). */
  seed: string | null; openProfile: (seedHex: string) => void
}
const C = createContext<Ctx>(null!)
export const useApp = () => useContext(C)

const fromHash = (): Route => { const h = location.hash.replace(/^#\/?/, '') as Route; return ROUTES.includes(h) ? h : 'files' }

export function AppProvider({ children }: { children: React.ReactNode }) {
  const [route, setRoute] = useState<Route>(fromHash)
  const [menuOpen, setMenuOpen] = useState(false)
  const [server, setServer] = useState<ServerInfo | null>(null)
  const [serverError, setServerError] = useState(false)
  const [seed, setSeed] = useState<string | null>(null)
  const recheck = useCallback(() => { info().then((s) => { setServer(s); setServerError(false) }, () => setServerError(true)) }, [])
  useEffect(recheck, [recheck])
  useEffect(() => { const on = () => { setRoute(fromHash()); setMenuOpen(false) }; addEventListener('hashchange', on); return () => removeEventListener('hashchange', on) }, [])
  const go = useCallback((r: Route) => { location.hash = '/' + r; setRoute(r); setMenuOpen(false); document.getElementById('main')?.scrollTo({ top: 0 }) }, [])
  const openProfile = useCallback((s: string) => { setSeed(s); go('profile') }, [go])
  const value = useMemo<Ctx>(() => ({ route, go, menuOpen, setMenuOpen, server, serverError, recheck, seed, openProfile }), [route, go, menuOpen, server, serverError, recheck, seed, openProfile])
  return <C.Provider value={value}>{children}</C.Provider>
}
