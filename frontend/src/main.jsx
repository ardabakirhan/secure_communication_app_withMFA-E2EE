import React from 'react'
import ReactDOM from 'react-dom/client'
import App from './App.jsx'
import './style.css'

// WebAuthn (biometric/passkey) cannot run on a raw IP-address origin: the browser
// rejects it with "127.0.0.1 is an invalid domain". Only "localhost" or a real
// domain is a valid Relying Party ID. Redirect IP-based access to localhost so the
// biometric flows work regardless of how the app is opened.
if (window.location.hostname === '127.0.0.1') {
  window.location.replace(
    window.location.href.replace('127.0.0.1', 'localhost')
  )
}

ReactDOM.createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
)
