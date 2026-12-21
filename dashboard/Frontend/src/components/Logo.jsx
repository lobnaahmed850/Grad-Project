// The NetGuard mark: a white N inside a light-blue G. Drawn as vector so it stays sharp at 16 px.
const G_COLOR = '#4db8f5'

function MarkPaths({ n = '#ffffff', g = G_COLOR }) {
  return (
    <>
      <path d="M886 600A286 286 0 1 1 791.4 387.5" fill="none" stroke={g} strokeWidth="32" />
      <path d="M725 583.5H902V616.5H725Z" fill={g} />
      <path d="M467 760V440H502L693 708V440H725V760H690L498 489V760Z" fill={n} />
    </>
  )
}

export function LogoMark({ size = 26, label, className }) {
  return (
    <svg width={size} height={size} viewBox="290 290 620 620" className={className}
      role={label ? 'img' : undefined} aria-label={label} aria-hidden={label ? undefined : 'true'} style={{ display: 'block', flex: 'none' }}>
      <MarkPaths />
    </svg>
  )
}

// The mark on a black rounded square: app icon and browser tab.
export function AppIcon({ size = 32, label }) {
  return (
    <svg width={size} height={size} viewBox="200 200 800 800"
      role={label ? 'img' : undefined} aria-label={label} aria-hidden={label ? undefined : 'true'} style={{ display: 'block', flex: 'none' }}>
      <rect x="200" y="200" width="800" height="800" rx="176" fill="#000000" />
      <MarkPaths />
    </svg>
  )
}
