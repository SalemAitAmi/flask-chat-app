import React, { useState, useEffect } from 'react';
import { useAuth } from '@context/AuthContext.jsx';
import { useCrypto } from '@context/CryptoContext.jsx';
import { api } from '@services/api.js';
import { formatTimeAgo } from '@utils/helpers.js';

export default function ChatSelectPage({ navigate }) {
  const { currentUser, logout } = useAuth();
  const { cryptoManager, isInitialized, isInitializing, initialize } = useCrypto();
  const [chats, setChats] = useState([]);
  const [previews, setPreviews] = useState({});
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    if (!currentUser) return undefined;
    let cancelled = false;
    (async () => {
      const ready = await initialize(currentUser);
      if (!ready || cancelled) { setLoading(false); return; }
      const data = await api.fetchChats();
      if (cancelled) return;
      const list = data.status === 'OK' ? data.chats : [];
      setChats(list);
      setLoading(false);
      await Promise.allSettled(list.map(async (chat) => {
        const text = await cryptoManager.previewLastMessage(chat);
        if (!cancelled) setPreviews(prev => ({ ...prev, [chat.id]: text }));
      }));
    })();
    return () => { cancelled = true; };
  }, [currentUser, initialize, cryptoManager]);

  const buttonsDisabled = isInitializing || !isInitialized;

  const handleLogout = (forgetDevice) => async (e) => {
    e.preventDefault();
    await logout({ forgetDevice });
    navigate('/login');
  };

  return (
    <div className="mx-auto" style={{ maxWidth: '42rem' }}>
      <div className="flex justify-between items-center" style={{ marginBottom: '1.5rem' }}>
        <h1 className="font-bold" style={{ fontSize: '1.5rem' }}>Your Chats</h1>
        <div className="flex items-center" style={{ gap: '0.75rem' }}>
          <a href="/new_chat" onClick={e => { e.preventDefault(); if (!buttonsDisabled) navigate('/new_chat'); }} className={`bg-blue-500 hover:bg-blue-600 text-white rounded-lg ${buttonsDisabled ? 'opacity-50 pointer-events-none' : ''}`} style={{ padding: '0.5rem 1rem' }} data-disabled={buttonsDisabled ? 'true' : undefined}>New Chat</a>
          <a href="/logout" onClick={handleLogout(false)} className="bg-gray-600 hover:bg-gray-700 text-white rounded-lg" style={{ padding: '0.5rem 1rem' }}>Logout</a>
          <button id="logout-forget" onClick={handleLogout(true)} className="text-gray-400 hover:text-white" style={{ fontSize: '0.75rem' }} title="Log out and remove your encrypted key cache from this browser (recommended on shared computers)">Logout &amp; forget this device</button>
        </div>
      </div>
      <div data-username={currentUser} className="hidden"></div>
      <div id="chat-list-container" style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
        {loading ? (
          <p className="text-gray-400 text-center" style={{ padding: '2rem 0' }}>Loading your chats...</p>
        ) : chats.length === 0 ? (
          <p className="text-gray-400 text-center" style={{ padding: '2rem 0' }}>No chats yet. Start a conversation!</p>
        ) : chats.map(chat => (
          <ChatListItem key={chat.id} chat={chat} currentUser={currentUser} preview={previews[chat.id]} navigate={navigate} />
        ))}
      </div>
    </div>
  );
}

function ChatListItem({ chat, currentUser, preview, navigate }) {
  const others = chat.participants.filter(p => p.username !== currentUser).map(p => p.username).sort().join(', ');
  const chatName = chat.type === 'group' ? (chat.name || others.substring(0, 40) || 'Empty Group') : (others || 'Unknown');
  const text = chat.last_message ? (preview ?? '[Decrypting…]') : 'No messages yet';
  const truncated = text.length > 50 ? text.substring(0, 47) + '...' : text;
  return (
    <a href={`/chat/${chat.id}`} onClick={e => { e.preventDefault(); navigate(`/chat/${chat.id}`); }} className="block bg-gray-800 hover:bg-gray-700 rounded-lg transition-colors border border-gray-700" style={{ padding: '1rem' }} data-chat-id={chat.id}>
      <div className="flex justify-between items-start">
        <div className="flex-1 min-w-0">
          <h3 className="font-semibold text-white truncate">
            {chatName}
            {chat.type === 'group' && <span className="bg-blue-900 text-blue-300 rounded" style={{ marginLeft: '0.5rem', fontSize: '0.75rem', padding: '0.25rem 0.5rem' }}>Group</span>}
          </h3>
          <p className="text-gray-400 truncate" style={{ fontSize: '0.875rem', marginTop: '0.25rem' }}>{truncated}</p>
        </div>
        <span className="text-gray-500" style={{ fontSize: '0.75rem', marginLeft: '0.5rem', flexShrink: 0 }}>{chat.last_message ? formatTimeAgo(chat.last_message.timestamp) : ''}</span>
      </div>
    </a>
  );
}