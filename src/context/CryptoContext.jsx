import React, { createContext, useContext, useState, useCallback, useRef } from 'react';
import { createCryptoManager } from '@crypto/crypto-manager.js';
import { preKeyWorkerManager } from '@crypto/prekey-worker-manager.js';
import { decryptWorkerManager } from '@crypto/decrypt-worker-manager.js';
import { tbgdhWorkerManager } from '@crypto/tbgdh-worker-manager.js';

const CryptoContext = createContext(null);

export function CryptoProvider({ children }) {
  const [isInitialized, setIsInitialized] = useState(false);
  const [isInitializing, setIsInitializing] = useState(false);
  const [passphraseNeeded, setPassphraseNeeded] = useState(false);
  const [initFailed, setInitFailed] = useState(false);
  const passphraseResolveRef = useRef(null);
  const managerRef = useRef(null);

  if (!managerRef.current) {
    if (typeof window !== 'undefined' && window._cryptoManagerInstance) {
      managerRef.current = window._cryptoManagerInstance;
    } else {
      managerRef.current = createCryptoManager();
    }
  }

  const promptForPassphrase = useCallback(() => {
    return new Promise((resolve) => {
      passphraseResolveRef.current = resolve;
      setPassphraseNeeded(true);
    });
  }, []);

  const submitPassphrase = useCallback((passphrase) => {
    setPassphraseNeeded(false);
    if (passphraseResolveRef.current) {
      passphraseResolveRef.current(passphrase);
      passphraseResolveRef.current = null;
    }
  }, []);

  const cancelPassphrase = useCallback(() => {
    setPassphraseNeeded(false);
    if (passphraseResolveRef.current) {
      passphraseResolveRef.current(null);
      passphraseResolveRef.current = null;
    }
  }, []);

  const initialize = useCallback(async (username) => {
    if (managerRef.current.isInitialized()) {
      setIsInitialized(true);
      return true;
    }
    setIsInitializing(true);
    try {
      const success = await managerRef.current.initialize(username, promptForPassphrase);
      setIsInitialized(success);
      setInitFailed(!success);
      if (success) {
        // Launch all workers in parallel on successful init
        Promise.all([
          preKeyWorkerManager.initialize(),
          decryptWorkerManager.initialize(),
          tbgdhWorkerManager.initialize()
        ]).catch(e => console.warn('[CryptoContext] Worker init warning:', e));
      }
      return success;
    } catch (error) {
      console.error('[CryptoContext] Init error:', error);
      setInitFailed(true);
      return false;
    } finally {
      setIsInitializing(false);
    }
  }, [promptForPassphrase]);

  const value = {
    cryptoManager: managerRef.current,
    isInitialized, isInitializing, initFailed, initialize,
    passphraseNeeded, submitPassphrase, cancelPassphrase
  };

  return <CryptoContext.Provider value={value}>{children}</CryptoContext.Provider>;
}

export function useCrypto() {
  const context = useContext(CryptoContext);
  if (!context) throw new Error('useCrypto must be used within CryptoProvider');
  return context;
}