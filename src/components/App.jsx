import React, { useState, useEffect } from 'react';
import { useAuth } from '@context/AuthContext.jsx';
import Layout from './Layout.jsx';
import LoginPage from './LoginPage.jsx';
import RegisterPage from './RegisterPage.jsx';
import ChatSelectPage from './ChatSelectPage.jsx';
import ChatPage from './ChatPage.jsx';
import NewChatPage from './NewChatPage.jsx';
import TestPage from './TestPage.jsx';
import ErrorPage from './ErrorPage.jsx';
import PassphraseModal from './modals/PassphraseModal.jsx';
import { useCrypto } from '@context/CryptoContext.jsx';

function getRoute() {
  const path = window.location.pathname;
  if (path === '/login') return 'login';
  if (path === '/register') return 'register';
  if (path === '/chat' || path === '/chat/') return 'chat-select';
  if (path.match(/^\/chat\/\d+$/)) return 'chat';
  if (path === '/new_chat') return 'new-chat';
  if (path === '/test') return 'test';
  if (path === '/') return 'chat-select';
  return 'error';
}

function getChatId() {
  const match = window.location.pathname.match(/^\/chat\/(\d+)$/);
  return match ? parseInt(match[1]) : null;
}

export default function App() {
  const [route, setRoute] = useState(getRoute());
  const [chatId, setChatId] = useState(getChatId());
  const { isAuthenticated, isLoading } = useAuth();
  const { passphraseNeeded, submitPassphrase, cancelPassphrase } = useCrypto();

  useEffect(() => {
    const handlePopState = () => {
      setRoute(getRoute());
      setChatId(getChatId());
    };
    window.addEventListener('popstate', handlePopState);
    return () => window.removeEventListener('popstate', handlePopState);
  }, []);

  const navigate = (path) => {
    window.history.pushState({}, '', path);
    setRoute(getRoute());
    setChatId(getChatId());
  };

  // Make navigate available globally for compatibility
  window.navigateTo = navigate;

  if (isLoading) {
    return (
      <Layout>
        <div className="flex justify-center items-center h-full">
          <svg className="animate-spin" style={{ height: '2rem', width: '2rem' }} xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24">
            <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4"></circle>
            <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
          </svg>
        </div>
      </Layout>
    );
  }

  if (!isAuthenticated && route !== 'login' && route !== 'register') {
    navigate('/login');
    return null;
  }

  let content;
  switch (route) {
    case 'login':
      content = <LoginPage navigate={navigate} />;
      break;
    case 'register':
      content = <RegisterPage navigate={navigate} />;
      break;
    case 'chat-select':
      content = <ChatSelectPage navigate={navigate} />;
      break;
    case 'chat':
      content = <ChatPage chatId={chatId} navigate={navigate} />;
      break;
    case 'new-chat':
      content = <NewChatPage navigate={navigate} />;
      break;
    case 'test':
      content = <TestPage />;
      break;
    default:
      content = <ErrorPage message="Page not found" navigate={navigate} />;
  }

  return (
    <Layout>
      {content}
      {passphraseNeeded && (
        <PassphraseModal onSubmit={submitPassphrase} onCancel={cancelPassphrase} />
      )}
    </Layout>
  );
}