import React, { createContext, useContext, useState, useCallback } from 'react';

const AppContext = createContext(null);

export function AppProvider({ children }) {
  const [currentChat, setCurrentChat] = useState(null);
  const [socket, setSocket] = useState(null);
  const [notifications, setNotifications] = useState([]);

  const showMessage = useCallback((message, isError = false) => {
    const id = Date.now();
    setNotifications(prev => [...prev, { id, message, isError }]);
    setTimeout(() => {
      setNotifications(prev => prev.filter(n => n.id !== id));
    }, 3000);
  }, []);

  const getLocalTimezone = useCallback(() => {
    return Intl.DateTimeFormat().resolvedOptions().timeZone;
  }, []);

  const value = {
    currentChat,
    setCurrentChat,
    socket,
    setSocket,
    showMessage,
    getLocalTimezone,
    notifications
  };

  return (
    <AppContext.Provider value={value}>
      {children}
      <NotificationContainer notifications={notifications} />
    </AppContext.Provider>
  );
}

function NotificationContainer({ notifications }) {
  return (
    <>
      {notifications.map(n => (
        <div
          key={n.id}
          className={`fixed top-[1rem] right-[1rem] p-[1rem] rounded-md z-50 ${
            n.isError ? 'bg-red-600' : 'bg-green-600'
          } text-white`}
          style={{ fontSize: '0.875rem' }}
        >
          {n.message}
        </div>
      ))}
    </>
  );
}

export function useApp() {
  const context = useContext(AppContext);
  if (!context) {
    throw new Error('useApp must be used within AppProvider');
  }
  return context;
}