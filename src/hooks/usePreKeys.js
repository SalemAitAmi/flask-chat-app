import { useState, useEffect, useRef } from 'react';
import { processPendingPreKeyGeneration, checkAndUpdatePreKeys } from '@services/auth.js';

export function usePreKeys(username, cryptoManager, isInitialized) {
  const [status, setStatus] = useState({ inProgress: false, completed: false, error: null });
  const processedRef = useRef(false);

  useEffect(() => {
    if (!username || processedRef.current) return;
    const hasPending = sessionStorage.getItem('pending_prekey_generation') !== null;
    if (!hasPending) {
      if (isInitialized) {
        checkAndUpdatePreKeys(username, cryptoManager).catch(() => {});
      }
      return;
    }

    processedRef.current = true;
    setStatus({ inProgress: true, completed: false, error: null });

    processPendingPreKeyGeneration()
      .then(success => {
        setStatus({ inProgress: false, completed: success, error: success ? null : 'Pre-key generation may have failed.' });
        if (success) setTimeout(() => setStatus(prev => ({ ...prev, completed: false })), 3000);
      })
      .catch(error => {
        setStatus({ inProgress: false, completed: false, error: error.message });
      });
  }, [username, cryptoManager, isInitialized]);

  return status;
}