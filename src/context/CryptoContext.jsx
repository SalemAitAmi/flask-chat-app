import React, { createContext, useContext, useState, useCallback, useRef } from 'react';
import { cryptoManager } from '@crypto/index.js';

const CryptoContext = createContext(null);

export function CryptoProvider({ children }) {
  const [isInitialized, setIsInitialized] = useState(cryptoManager.isInitialized());
  const [isInitializing, setIsInitializing] = useState(false);
  const [passphrasePrompt, setPassphrasePrompt] = useState(null); // { retry }
  const resolveRef = useRef(null);

  const promptForPassphrase = useCallback(({ retry } = {}) => new Promise((resolve) => {
    resolveRef.current = resolve;
    setPassphrasePrompt({ retry: !!retry });
  }), []);

  const submitPassphrase = useCallback((passphrase) => {
    setPassphrasePrompt(null);
    resolveRef.current?.(passphrase);
    resolveRef.current = null;
  }, []);

  const cancelPassphrase = useCallback(() => {
    setPassphrasePrompt(null);
    resolveRef.current?.(null);
    resolveRef.current = null;
  }, []);

  /** options.password: the login password, only available right after login (unwraps the cached seed). */
  const initialize = useCallback(async (username, options = {}) => {
    if (cryptoManager.isInitialized() && cryptoManager.getUsername() === username) { setIsInitialized(true); return true; }
    setIsInitializing(true);
    try {
      const success = await cryptoManager.initialize(username, promptForPassphrase, options);
      setIsInitialized(success);
      if (success) cryptoManager.maintainPreKeys().catch(e => console.warn('[CryptoContext] pre-key maintenance:', e.message));
      return success;
    } finally {
      setIsInitializing(false);
    }
  }, [promptForPassphrase]);

  return (
    <CryptoContext.Provider value={{ cryptoManager, isInitialized, isInitializing, initialize, passphrasePrompt, submitPassphrase, cancelPassphrase }}>
      {children}
    </CryptoContext.Provider>
  );
}

export function useCrypto() {
  const ctx = useContext(CryptoContext);
  if (!ctx) throw new Error('useCrypto must be used within CryptoProvider');
  return ctx;
}