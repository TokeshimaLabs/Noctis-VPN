import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import App from './App'
import './styles/globals.css'

// Apply cached theme synchronously before first React paint so light-mode users never see a dark flash.
try {
  const cached = window.localStorage.getItem('noctis-theme')
  const preferLight =
    cached === 'light' ||
    (cached === 'system' && window.matchMedia('(prefers-color-scheme: light)').matches)
  document.documentElement.classList.toggle('light', preferLight)
  document
    .querySelector('meta[name="theme-color"]')
    ?.setAttribute('content', preferLight ? '#e7eaee' : '#060709')
} catch {
  // Ignore restricted storage environments.
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
