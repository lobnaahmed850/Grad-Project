import { HashRouter, Navigate, Route, Routes, useLocation } from 'react-router-dom'
import { MotionConfig } from 'framer-motion'
import { SettingsProvider, useSettings } from './hooks/useSettings'
import { AuthProvider, useAuth } from './hooks/useAuth'
import { DataProvider } from './hooks/useNetGuardData'
import { ImportsProvider, useImports } from './hooks/useImports'
import { FiltersProvider } from './hooks/useFilters'
import AppLayout from './layouts/AppLayout'
import LoginPage from './pages/LoginPage'
import SignedOutPage from './pages/SignedOutPage'

// Changing the data source, the token, or the set of opened flow files starts the data layer again.
function DataRoot({ children }) {
  const { settings } = useSettings()
  const { token } = useAuth()
  const { flowKey } = useImports()
  const key = settings.mode === 'files' ? `files|${flowKey}`
    : settings.mode === 'offline' ? `offline|${token}` : `live|${token ?? settings.token}`
  return <DataProvider key={key}>{children}</DataProvider>
}

// Every page except sign in and signed out needs a session (signed in, or continued without signing in).
function RequireSession({ children }) {
  const { session } = useAuth()
  const location = useLocation()
  if (!session) return <Navigate to="/login" replace state={{ from: `${location.pathname}${location.search}` }} />
  return children
}

export default function App() {
  return (
    <MotionConfig reducedMotion="user">
      <HashRouter>
        <SettingsProvider>
          <AuthProvider>
            <Routes>
              <Route path="/login" element={<LoginPage />} />
              <Route path="/signed-out" element={<SignedOutPage />} />
              <Route path="/*" element={(
                <RequireSession>
                  <ImportsProvider>
                    <DataRoot>
                      <FiltersProvider>
                        <AppLayout />
                      </FiltersProvider>
                    </DataRoot>
                  </ImportsProvider>
                </RequireSession>
              )} />
            </Routes>
          </AuthProvider>
        </SettingsProvider>
      </HashRouter>
    </MotionConfig>
  )
}
