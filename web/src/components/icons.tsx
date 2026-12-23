export type StageKind = 'substitution' | 'permutation' | 'word-rotation' | 'gf256-mixing'

/** Operation glyphs: drawn on a 12×12 grid with square caps, stroke = currentColor. */
export function OpGlyph({ kind, className }: { kind: StageKind; className?: string }) {
  const p = { fill: 'none', stroke: 'currentColor', strokeWidth: 1.6, strokeLinecap: 'butt' as const, strokeLinejoin: 'miter' as const }
  return (
    <svg viewBox="0 0 12 12" className={className ?? 'opglyph'} aria-hidden="true" focusable="false">
      {kind === 'substitution' && <g {...p}><rect x="1" y="1" width="6" height="6" /><rect x="5" y="5" width="6" height="6" fill="currentColor" /></g>}
      {kind === 'permutation' && <g {...p}><path d="M1 3h3l4 6h3M1 9h3l4-6h3" /></g>}
      {kind === 'word-rotation' && <g {...p}><path d="M10 6a4 4 0 1 1-1.2-2.8" /><path d="M10 1v3H7" /></g>}
      {kind === 'gf256-mixing' && <g {...p}><path d="M1 2h3l3 4-3 4H1M7 6h4" /></g>}
    </svg>
  )
}

const P = { fill: 'none', stroke: 'currentColor', strokeWidth: 1.6, strokeLinecap: 'butt' as const, strokeLinejoin: 'miter' as const }
export type IconName = 'play' | 'pause' | 'next' | 'prev' | 'first' | 'last' | 'reset' | 'check' | 'x' | 'download' | 'arrow' | 'eye' | 'eyeoff' | 'plus' | 'minus' | 'fit' | 'full' | 'menu' | 'upload'
export function Icon({ name, size = 14 }: { name: IconName; size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 14 14" aria-hidden="true" focusable="false" style={{ flexShrink: 0 }}>
      {name === 'play' && <path d="M3 1.5v11l9-5.5z" fill="currentColor" />}
      {name === 'pause' && <path d="M3 1.5h3v11H3zM8 1.5h3v11H8z" fill="currentColor" />}
      {name === 'next' && <g><path d="M3 1.5v11l7-5.5z" fill="currentColor" /><path d="M11.5 1.5v11" {...P} /></g>}
      {name === 'prev' && <g><path d="M11 1.5v11L4 7z" fill="currentColor" /><path d="M2.5 1.5v11" {...P} /></g>}
      {name === 'first' && <g><path d="M2 1.5v11" {...P} /><path d="M12 2L5 7l7 5" {...P} /></g>}
      {name === 'last' && <g><path d="M12 1.5v11" {...P} /><path d="M2 2l7 5-7 5" {...P} /></g>}
      {name === 'reset' && <g {...P}><path d="M2 7a5 5 0 1 0 1.6-3.7" /><path d="M2 1.5V4.5h3" /></g>}
      {name === 'check' && <path d="M2 7.5l3.5 3.5L12 3" {...P} />}
      {name === 'x' && <path d="M2.5 2.5l9 9M11.5 2.5l-9 9" {...P} />}
      {name === 'download' && <g {...P}><path d="M7 1v8M3.5 6L7 9.5 10.5 6M1.5 12.5h11" /></g>}
      {name === 'upload' && <g {...P}><path d="M7 10V2M3.5 5L7 1.5 10.5 5M1.5 12.5h11" /></g>}
      {name === 'arrow' && <path d="M1 7h11M8 3l4 4-4 4" {...P} />}
      {name === 'eye' && <g {...P}><path d="M1 7s2.3-4 6-4 6 4 6 4-2.3 4-6 4-6-4-6-4z" /><circle cx="7" cy="7" r="1.6" /></g>}
      {name === 'eyeoff' && <g {...P}><path d="M1 7s2.3-4 6-4 6 4 6 4-2.3 4-6 4-6-4-6-4z" /><path d="M2 12L12 2" /></g>}
      {name === 'plus' && <path d="M7 2v10M2 7h10" {...P} />}
      {name === 'minus' && <path d="M2 7h10" {...P} />}
      {name === 'fit' && <path d="M1 5V1h4M9 1h4v4M13 9v4H9M5 13H1V9" {...P} />}
      {name === 'full' && <path d="M1 5V1h4M13 5V1H9M13 9v4H9M1 9v4h4" {...P} />}
      {name === 'menu' && <path d="M1 3.5h12M1 7h12M1 10.5h12" {...P} />}
    </svg>
  )
}

/** DCL mark: a 4×4 byte block whose second row has been rotated and one cell marked. */
export function LogoMark({ size = 26 }: { size?: number }) {
  const cells: React.ReactElement[] = []
  for (let r = 0; r < 4; r++) for (let c = 0; c < 4; c++) {
    const shift = r === 1 ? 4 : 0
    const filled = (r === 0 && c === 2) || (r === 3 && c === 0)
    cells.push(<rect key={`${r}${c}`} x={1 + c * 6 + shift} y={1 + r * 6} width="5" height="5" fill={filled ? (r === 0 ? 'var(--op-p)' : 'var(--ink)') : 'none'} stroke="var(--ink)" strokeWidth="1" />)
  }
  return <svg width={size} height={size} viewBox="0 0 30 26" role="img" aria-label="Dynamic Cipher Lab">{cells}</svg>
}
