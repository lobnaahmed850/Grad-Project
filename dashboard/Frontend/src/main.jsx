import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import '@fontsource-variable/host-grotesk'
import '@fontsource/atkinson-hyperlegible-mono/400.css'
import '@fontsource/atkinson-hyperlegible-mono/500.css'
import '@xyflow/react/dist/style.css'
import './styles/theme.css'
import './styles/layout.css'
import './styles/components.css'
import './styles/pages.css'
import './styles/auth.css'
import App from './App.jsx'

createRoot(document.getElementById('root')).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
