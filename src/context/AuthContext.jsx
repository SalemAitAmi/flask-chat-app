import React, { createContext, useContext, useState, useCallback, useEffect } from 'react';
import { disconnectSocket } from '@services/socket.js';
import { clearSessionData, setCurrentUser, getCurrentUser } from '@crypto/storage.js';

const AuthContext = createContext(null);

const SESSION_USER_KEY = 'e2e_current_user';

export function AuthProvider({ children }) {
  const [currentUser, setCurrentUserState] = useState(null);
  const [isAuthenticated, setIsAuthenticated] = useState(false);
  const [isLoading, setIsLoading] = useState(true);

  // On mount, check if we have a stored session user and validate the
  // server-side Flask session is still alive with a lightweight call.
  useEffect(() => {
    const storedUser = sessionStorage.getItem(SESSION_USER_KEY);
    if (!storedUser) {
      setIsLoading(false);
      return;
    }
    // Validate the Flask session is still valid by hitting an authenticated endpoint.
    // /api/chats is lightweight and returns 401 if the session expired.
    fetch('/api/chats')
      .then(resp => {
        if (resp.ok) {
          setCurrentUserState(storedUser);
          setCurrentUser(storedUser);
          setIsAuthenticated(true);
        } else {
          // Session expired server-side
          sessionStorage.removeItem(SESSION_USER_KEY);
          clearSessionData();
        }
      })
      .catch(() => {
        sessionStorage.removeItem(SESSION_USER_KEY);
      })
      .finally(() => setIsLoading(false));
  }, []);

  const login = useCallback(async (username, password) => {
    const resp = await fetch('/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password })
    });
    const data = await resp.json();
    if (data.status === 'OK') {
      const user = data.username || username;
      sessionStorage.setItem(SESSION_USER_KEY, user);
      setCurrentUserState(user);
      setCurrentUser(user);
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
    sessionStorage.removeItem(SESSION_USER_KEY);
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
      login, logout, register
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