import React, { createContext, useContext, useState, useCallback, useEffect } from 'react';
import { api } from '@services/api.js';
import { disconnectSocket } from '@services/socket.js';
import { cryptoManager, keystore } from '@crypto/index.js';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [currentUser, setCurrentUser] = useState(null);
  const [isAuthenticated, setIsAuthenticated] = useState(false);
  const [isLoading, setIsLoading] = useState(true);

  useEffect(() => {
    api.session().then(d => {
      if (d.status === 'OK') {
        setCurrentUser(d.username);
        keystore.setSessionUser(d.username);
        setIsAuthenticated(true);
      } else {
        keystore.clearSessionUser();
      }
    }).finally(() => setIsLoading(false));
  }, []);

  const login = useCallback(async (username, password) => {
    const data = await api.login(username, password);
    if (data.status !== 'OK') return { success: false, message: data.message };
    keystore.setSessionUser(data.username);
    setCurrentUser(data.username);
    setIsAuthenticated(true);
    return { success: true };
  }, []);

  /** forgetDevice removes this user's wrapped seed from the browser as well. */
  const logout = useCallback(async ({ forgetDevice = false } = {}) => {
    await cryptoManager.signOut({ forgetDevice });
    disconnectSocket();
    await api.logout();
    setCurrentUser(null);
    setIsAuthenticated(false);
  }, []);

  const register = useCallback((payload) => api.register(payload), []);

  return (
    <AuthContext.Provider value={{ currentUser, isAuthenticated, isLoading, login, logout, register }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used within AuthProvider');
  return ctx;
}