// Sign in. The service checks the password; until it has accounts (the backend step), the page says so
// and, unless VITE_AUTH_REQUIRED is "true", lets the analyst continue without signing in.
import { useState } from 'react'
import { Navigate, useLocation, useNavigate } from 'react-router-dom'
import { LogoMark } from '../components/Logo'
import { useAuth } from '../hooks/useAuth'
import { useSettings } from '../hooks/useSettings'

const ERRORS = {
  empty: 'Enter your username and password.',
  wrong: 'That username or password isn’t right. Try again.',
  missing: 'The NetGuard service has no sign-in yet. Accounts come with the backend step.',
  unreachable: 'The NetGuard service didn’t answer. Start it, then try again.',
  invalid: 'The service answered in a way the dashboard doesn’t understand. Check the service version.',
}

const OFFLINE_ERRORS = {
  missing: 'This server has no sign-in. Check that the offline-analysis backend runs on port 8091.',
  unreachable: 'The offline-analysis backend didn’t answer. Start it in backend\\ with .venv\\Scripts\\python -m app serve, then try again.',
}

export default function LoginPage() {
  const auth = useAuth()
  const { settings, update } = useSettings()
  const offline = settings.mode === 'offline'
  const navigate = useNavigate()
  const location = useLocation()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState(null)
  const [busy, setBusy] = useState(false)
  const target = location.state?.from && location.state.from !== '/login' ? location.state.from : '/'

  if (auth.session) return <Navigate to={target} replace />

  async function submit(event) {
    event.preventDefault()
    if (!username.trim() || !password) { setError('empty'); return }
    setBusy(true)
    setError(null)
    const result = await auth.signIn(username.trim(), password)
    setBusy(false)
    if (result.ok) { navigate(target, { replace: true }); return }
    setPassword('')
    setError(result.reason)
    if (result.reason === 'missing' || result.reason === 'unreachable') auth.checkService()
  }

  function continueAnyway() {
    auth.continueWithoutSignIn()
    navigate(target, { replace: true })
  }

  const noSignIn = auth.service.checked && !auth.service.available
  const invalid = error === 'wrong' || error === 'empty'

  return (
    <div className="auth-page">
      <section className="auth-brand" aria-label="NetGuard">
        <div className="auth-brand-top"><LogoMark size={26} /><span>NetGuard</span></div>
        <div className="auth-brand-main">
          <LogoMark size={120} />
          <span className="auth-wordmark">NetGuard</span>
          <p>Network security monitoring for the NetGuard lab.</p>
        </div>
        <p className="auth-brand-foot">Your administrator creates your account and decides which pages you can open.</p>
      </section>

      <main className="auth-main">
        <form className="auth-form" onSubmit={submit} aria-labelledby="signin-title" noValidate>
          <div className="auth-head">
            <h1 id="signin-title">Sign in</h1>
            <p>Use the account your NetGuard administrator gave you.</p>
          </div>
          <label className="auth-field">Username
            <input className={`auth-input ${invalid ? 'err' : ''}`} type="text" name="username" autoComplete="username" value={username}
              onChange={(e) => setUsername(e.target.value)} aria-invalid={invalid || undefined} aria-describedby={error ? 'signin-error' : undefined} autoFocus />
          </label>
          <label className="auth-field">Password
            <input className={`auth-input ${invalid ? 'err' : ''}`} type="password" name="password" autoComplete="current-password" value={password}
              onChange={(e) => setPassword(e.target.value)} aria-invalid={invalid || undefined} aria-describedby={error ? 'signin-error' : undefined} />
          </label>
          {error && <p id="signin-error" role="alert" className="auth-error">{(offline && OFFLINE_ERRORS[error]) || ERRORS[error] || ERRORS.invalid}</p>}
          <button className="btn primary auth-submit" type="submit" disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}</button>

          {noSignIn && (
            <div className="auth-notice" role="status">
              <p>
                {auth.service.reason === 'unreachable'
                  ? `The ${offline ? 'offline-analysis backend' : 'NetGuard service'} isn’t running, so nobody can sign in right now.`
                  : 'Sign-in isn’t set up on the NetGuard service yet. It comes with the backend step.'}
              </p>
              {!auth.required && <button type="button" className="btn" onClick={continueAnyway}>Continue without signing in</button>}
            </div>
          )}
          <p className="auth-source">
            Signing in to {offline ? 'the offline-analysis backend (uploaded captures)' : 'the NetGuard service'}.{' '}
            <button type="button" className="link-button" onClick={() => { setError(null); update({ mode: offline ? 'live' : 'offline' }) }}>
              Use {offline ? 'the NetGuard service' : 'the offline-analysis backend'} instead
            </button>
          </p>
          <p className="auth-foot">Forgot your password? Ask your administrator to reset it.</p>
        </form>
      </main>
    </div>
  )
}
