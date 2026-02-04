import React, { createContext, useContext, useState, useCallback, useEffect } from 'react';
import { disconnectSocket } from '@services/socket.js';
import { clearSessionData, setCurrentUser } from '@crypto/storage.js';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [currentUser, setCurrentUserState] = useState(null);
  const [isAuthenticated, setIsAuthenticated] = useState(false);
  const [isLoading, setIsLoading] = useState(true);

  const checkAuth = useCallback(async () => {
    try {
      const resp = await fetch('/api/current_user');
      if (resp.ok) {
        const data = await resp.json();
        if (data.status === 'OK' && data.username) {
          setCurrentUserState(data.username);
          setCurrentUser(data.username);
          setIsAuthenticated(true);
        } else {
          clearSessionData();
          setCurrentUserState(null);
          setIsAuthenticated(false);
        }
      } else {
        if (resp.status === 401) clearSessionData();
        setCurrentUserState(null);
        setIsAuthenticated(false);
      }
    } catch {
      setCurrentUserState(null);
      setIsAuthenticated(false);
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => { checkAuth(); }, [checkAuth]);

  const login = useCallback(async (username, password) => {
    const resp = await fetch('/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password })
    });
    const data = await resp.json();
    if (data.status === 'OK') {
      setCurrentUserState(username);
      setCurrentUser(username);
      setIsAuthenticated(true);
      return { success: true };
    }
    return { success: false, message: data.message };
  }, []);

  const logout = useCallback(async () => {
    if (window._cryptoManagerInstance?.cleanup) {
      await window._cryptoManagerInstance.cleanup();
    }
    disconnectSocket();
    clearSessionData();
    await fetch('/logout');
    setCurrentUserState(null);
    setIsAuthenticated(false);
  }, []);

  const register = useCallback(async (username, password, publicKeyBundle, passphraseSalt) => {
    const resp = await fetch('/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password, public_key_bundle: publicKeyBundle, passphrase_salt: passphraseSalt })
    });
    return resp.json();
  }, []);

  return (
    <AuthContext.Provider value={{
      currentUser, setCurrentUser: setCurrentUserState,
      isAuthenticated, isLoading,
      login, logout, register, checkAuth
    }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used within AuthProvider');
  return ctx;
}