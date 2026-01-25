import React, { createContext, useContext, useState, useCallback, useEffect } from 'react';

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
          setCurrentUser(null);
          setIsAuthenticated(false);
        }
      } else {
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

  useEffect(() => {
    checkAuth();
  }, [checkAuth]);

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
    await fetch('/logout');
    setCurrentUser(null);
    setIsAuthenticated(false);
  }, []);

  const register = useCallback(async (username, password, publicKeyBundle, passphraseSalt) => {
    const response = await fetch('/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username,
        password,
        public_key_bundle: publicKeyBundle,
        passphrase_salt: passphraseSalt
      })
    });
    const data = await response.json();
    return data;
  }, []);

  const value = {
    currentUser,
    setCurrentUser,
    isAuthenticated,
    isLoading,
    login,
    logout,
    register,
    checkAuth
  };

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within AuthProvider');
  }
  return context;
}