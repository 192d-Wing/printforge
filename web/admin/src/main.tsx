import React from 'react';
import ReactDOM from 'react-dom/client';
import App from './App';
import './index.css';

// Back and Forward can bring a page back exactly as it was left, with a session
// that has been signed out since. Load it again instead.
window.addEventListener('pageshow', (event) => {
  if (event.persisted) window.location.reload();
});

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
