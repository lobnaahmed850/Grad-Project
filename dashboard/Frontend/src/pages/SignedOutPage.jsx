// Shown after Sign out.
import { Link } from 'react-router-dom'
import { LogoMark } from '../components/Logo'

export default function SignedOutPage() {
  return (
    <div className="signed-out">
      <div className="signed-out-card">
        <LogoMark size={44} />
        <h1>You’ve signed out</h1>
        <p>Close this tab if you’re on a shared computer.</p>
        <Link className="btn primary auth-submit" to="/login">Sign in again</Link>
      </div>
    </div>
  )
}
