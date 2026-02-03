import React, { createContext, useContext, useState, useCallback, useEffect } from 'react';
import { disconnectSocket } from '@services/socket.js';
import { clearAllStorage } from '@crypto/storage.js';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [currentUser, setCurrentUser] = useState(null);
  const [isAuthenticated, setIsAuthenticated] = useState(false);
  const [isLoading, setIsLoading] = useState(true);

  const checkAuth = useCallback(async () => {
    try {
      const response = await fetch('/api/current_user');
      if (response.ok) {
        const data = await response.json();
        if (data.status === 'OK' && data.username) {
          setCurrentUser(data.username);
          setIsAuthenticated(true);
        } else {
          // Server rejected — stale session, clear local crypto state
          await clearAllStorage();
          setCurrentUser(null);
          setIsAuthenticated(false);
        }
      } else {
        if (response.status === 401) await clearAllStorage();
        setCurrentUser(null);
        setIsAuthenticated(false);
      }
    } catch {
      setCurrentUser(null);
      setIsAuthenticated(false);
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => { checkAuth(); }, [checkAuth]);

  const login = useCallback(async (username, password) => {
    const response = await fetch('/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password })
    });
    const data = await response.json();
    if (data.status === 'OK') {
      setCurrentUser(username);
      setIsAuthenticated(true);
      return { success: true };
    }
    return { success: false, message: data.message };
  }, []);

  const logout = useCallback(async () => {
    disconnectSocket();
    // Clean up crypto manager if it exists
    if (window._cryptoManagerInstance?.cleanup) {
      await window._cryptoManagerInstance.cleanup();
    }
    await clearAllStorage();
    await fetch('/logout');
    setCurrentUser(null);
    setIsAuthenticated(false);
  }, []);

  const register = useCallback(async (username, password, publicKeyBundle, passphraseSalt) => {
    const response = await fetch('/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username, password,
        public_key_bundle: publicKeyBundle,
        passphrase_salt: passphraseSalt
      })
    });
    return response.json();
  }, []);

  const value = {
    currentUser, setCurrentUser, isAuthenticated, isLoading,
    login, logout, register, checkAuth
  };

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const context = useContext(AuthContext);
  if (!context) throw new Error('useAuth must be used within AuthProvider');
  return context;
}