import React from 'react'
import ReactDOM from 'react-dom/client'
import App from './App'
import './index.css'

// Apply the theme before first paint (ADR-026): the stored choice
// in localStorage wins, otherwise the OS prefers-color-scheme.
// App.tsx keeps the same key in sync when the user toggles.
const storedTheme = (() => {
  try {
    return localStorage.getItem('qiming-theme')
  } catch {
    return null
  }
})()
document.documentElement.dataset.theme =
  storedTheme === 'light' || storedTheme === 'dark'
    ? storedTheme
    : window.matchMedia('(prefers-color-scheme: dark)').matches
      ? 'dark'
      : 'light'

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
)
