import { Link } from 'react-router-dom'
import Panel from '../components/Panel'
import { EmptyState } from '../components/States'

export default function NotFoundPage() {
  return (
    <div className="page">
      <Panel>
        <EmptyState title="Page not found" action={<Link className="btn" to="/">Back to Overview</Link>} />
      </Panel>
    </div>
  )
}
