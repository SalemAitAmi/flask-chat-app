import React, { useState, useEffect } from 'react';
import { useAuth } from '@context/AuthContext.jsx';
import { useCrypto } from '@context/CryptoContext.jsx';
import { usePreKeys } from '@hooks/usePreKeys.js';
import { fetchChats } from '@services/api.js';
import { formatTimeAgo, escapeHtml } from '@utils/helpers.js';

export default function ChatSelectPage({ navigate }) {
  const { currentUser, logout } = useAuth();
  const { cryptoManager, isInitialized, isInitializing, initialize } = useCrypto();
  const [chats, setChats] = useState([]);
  const [loading, setLoading] = useState(true);
  const preKeyStatus = usePreKeys(currentUser, cryptoManager, isInitialized);

  useEffect(() => {
    if (!currentUser) return;
    initialize(currentUser).then(success => {
      if (success) {
        fetchChats().then(setChats).catch(console.error).finally(() => setLoading(false));
      } else {
        setLoading(false);
      }
    });
  }, [currentUser, initialize]);

  const buttonsDisabled = isInitializing || !isInitialized;

  const handleLogout = async (e) => {
    e.preventDefault();
    await logout();
    navigate('/login');
  };

  return (
    <div className="mx-auto" style={{ maxWidth: '42rem' }}>
      <div className="flex justify-between items-center" style={{ marginBottom: '1.5rem' }}>
        <h1 className="font-bold" style={{ fontSize: '1.5rem' }}>Your Chats</h1>
        <div className="flex" style={{ gap: '0.75rem' }}>
          <a href="/new_chat" onClick={e => { e.preventDefault(); if (!buttonsDisabled) navigate('/new_chat'); }} className={`bg-blue-500 hover:bg-blue-600 text-white rounded-lg flex items-center ${buttonsDisabled ? 'opacity-50 pointer-events-none' : ''}`} style={{ padding: '0.5rem 1rem' }} data-disabled={buttonsDisabled ? 'true' : undefined}>
            <svg style={{ width: '1.25rem', height: '1.25rem', marginRight: '0.5rem' }} fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M12 4v16m8-8H4"></path></svg>
            New Chat
          </a>
          <a href="/logout" onClick={handleLogout} className={`bg-gray-600 hover:bg-gray-700 text-white rounded-lg ${buttonsDisabled ? 'opacity-50 pointer-events-none' : ''}`} style={{ padding: '0.5rem 1rem' }}>Logout</a>
        </div>
      </div>

      <div data-username={currentUser} className="hidden"></div>
      <div id="banner-container">
        {preKeyStatus.inProgress && <PreKeyBanner type="progress" />}
        {preKeyStatus.completed && <PreKeyBanner type="success" />}
        {preKeyStatus.error && <PreKeyBanner type="error" message={preKeyStatus.error} />}
      </div>

      <div id="chat-list-container" style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
        {loading ? (
          <div className="text-center" style={{ padding: '2rem 0' }}>
            <svg className="animate-spin mx-auto text-blue-500" style={{ height: '2rem', width: '2rem', marginBottom: '0.75rem' }} fill="none" viewBox="0 0 24 24">
              <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4"></circle>
              <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
            </svg>
            <p className="text-gray-400">Loading your chats...</p>
          </div>
        ) : chats.length === 0 ? (
          <div className="text-center" style={{ padding: '2rem 0' }}>
            <p className="text-gray-400" style={{ marginBottom: '1rem' }}>No chats yet. Start a conversation!</p>
          </div>
        ) : (
          chats.map(chat => <ChatListItem key={chat.id} chat={chat} currentUser={currentUser} cryptoManager={cryptoManager} navigate={navigate} />)
        )}
      </div>
    </div>
  );
}

function ChatListItem({ chat, currentUser, cryptoManager, navigate }) {
  let chatName;
  if (chat.type === 'group') {
    chatName = chat.name || chat.participants.filter(p => p.username !== currentUser).map(p => p.username).sort().join(', ').substring(0, 40) || 'Empty Group';
  } else {
    chatName = chat.participants.find(p => p.username !== currentUser)?.username || 'Unknown';
  }

  // Decrypt last message preview from conversation cache or encrypted data
  let lastMessage = 'No messages yet';
  const conv = cryptoManager.getAllConversations().get(chat.id);
  if (conv?.lastMessage) {
    lastMessage = conv.lastMessage;
  } else if (chat.last_message?.encrypted_message && cryptoManager.hasConversation(chat.id)) {
    try {
      lastMessage = cryptoManager.decryptMessage(chat.id, chat.last_message.encrypted_message);
    } catch { lastMessage = '[Encrypted message]'; }
  }

  const truncated = lastMessage.length > 50 ? lastMessage.substring(0, 47) + '...' : lastMessage;
  const timeAgo = chat.last_message ? formatTimeAgo(chat.last_message.timestamp) : '';

  return (
    <a href={`/chat/${chat.id}`} onClick={e => { e.preventDefault(); navigate(`/chat/${chat.id}`); }} className="block bg-gray-800 hover:bg-gray-700 rounded-lg transition-colors border border-gray-700" style={{ padding: '1rem' }}>
      <div className="flex justify-between items-start">
        <div className="flex-1 min-w-0">
          <h3 className="font-semibold text-white truncate">
            {escapeHtml(chatName)}
            {chat.type === 'group' && <span className="bg-blue-900 text-blue-300 rounded" style={{ marginLeft: '0.5rem', fontSize: '0.75rem', padding: '0.25rem 0.5rem' }}>Group</span>}
          </h3>
          <p className="text-gray-400 truncate" style={{ fontSize: '0.875rem', marginTop: '0.25rem' }}>{escapeHtml(truncated)}</p>
        </div>
        <span className="text-gray-500" style={{ fontSize: '0.75rem', marginLeft: '0.5rem', flexShrink: 0 }}>{timeAgo}</span>
      </div>
    </a>
  );
}

function PreKeyBanner({ type, message }) {
  if (type === 'progress') {
    return (
      <div className="bg-blue-600 text-white rounded-lg flex items-center" style={{ padding: '0.75rem 1rem', marginBottom: '1rem' }}>
        <svg className="animate-spin" style={{ width: '1.25rem', height: '1.25rem', marginRight: '0.75rem', flexShrink: 0 }} fill="none" viewBox="0 0 24 24">
          <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4"></circle>
          <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
        </svg>
        <div><span className="font-medium">Setting up end-to-end encryption...</span><p className="opacity-90" style={{ fontSize: '0.875rem' }}>This happens once. You can start chatting now!</p></div>
      </div>
    );
  }
  if (type === 'success') {
    return (
      <div className="bg-green-600 text-white rounded-lg flex items-center" style={{ padding: '0.75rem 1rem', marginBottom: '1rem' }}>
        <span className="font-medium">End-to-end encryption setup complete!</span>
      </div>
    );
  }
  return (
    <div className="bg-yellow-600 text-white rounded-lg flex items-center" style={{ padding: '0.75rem 1rem', marginBottom: '1rem' }}>
      <span className="font-medium">Encryption Setup Warning: </span><span className="opacity-90" style={{ fontSize: '0.875rem', marginLeft: '0.25rem' }}>{message}</span>
    </div>
  );
}