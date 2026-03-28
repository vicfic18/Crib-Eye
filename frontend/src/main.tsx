import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import ThreatConsole from './views/ThreatConsole.tsx'

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <ThreatConsole />
  </StrictMode>,
)
