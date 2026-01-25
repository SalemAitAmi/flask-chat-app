import React from 'react';
import { createRoot } from 'react-dom/client';
import App from './components/App.jsx';
import { AppProvider } from './context/AppContext.jsx';
import { AuthProvider } from './context/AuthContext.jsx';
import { CryptoProvider } from './context/CryptoContext.jsx';
import './index.css';

const container = document.getElementById('root');
const root = createRoot(container);

root.render(
  <AppProvider>
    <AuthProvider>
      <CryptoProvider>
        <App />
      </CryptoProvider>
    </AuthProvider>
  </AppProvider>
);