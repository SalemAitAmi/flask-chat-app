import React, { useState, useEffect, useRef, useCallback } from 'react';
import { useAuth } from '@context/AuthContext.jsx';
import { useCrypto } from '@context/CryptoContext.jsx';
import { useApp } from '@context/AppContext.jsx';
import { useWebSocket } from '@hooks/useWebSocket.js';
import { groupMessagesByDate } from '@utils/date.js';
import { escapeHtml } from '@utils/helpers.js';
import { sendMessage as apiSendMessage } from '@services/api.js';
import EditNameModal from './modals/EditNameModal.jsx';
import ManageUsersModal from './modals/ManageUsersModal.jsx';

export default function ChatPage({ chatId, navigate }) {
  const { currentUser } = useAuth();
  const { cryptoManager, isInitialized, initialize } = useCrypto();
  const { showMessage, setCurrentChat } = useApp();
  const [messages, setMessages] = useState([]);
  const [decryptedTexts, setDecryptedTexts] = useState(new Map());
  const [participants, setParticipants] = useState([]);
  const [chatName, setChatName] = useState('');
  const [isGroup, setIsGroup] = useState(false);
  const [customName, setCustomName] = useState(false);
  const [loading, setLoading] = useState(true);
  const [messageText, setMessageText] = useState('');
  const [showEditModal, setShowEditModal] = useState(false);
  const [showManageModal, setShowManageModal] = useState(false);
  const containerRef = useRef(null);
  const textareaRef = useRef(null);

  useEffect(() => { setCurrentChat(chatId); return () => setCurrentChat(null); }, [chatId, setCurrentChat]);

  useEffect(() => {
    if (!currentUser || !chatId) return;
    (async () => {
      if (!isInitialized) {
        const success = await initialize(currentUser);
        if (!success) { showMessage('E2E encryption setup required', true); return; }
      }
      if (!cryptoManager.hasConversation(chatId)) {
        const setupOk = await cryptoManager.initializeConversation(chatId);
        if (!setupOk) { showMessage('Failed to initialize chat encryption', true); return; }
      }
      await loadChatData();
    })();
  }, [currentUser, chatId, isInitialized]);

  const loadChatData = async () => {
    try {
      const response = await fetch(`/api/chat/${chatId}`);
      const data = await response.json();
      if (data.status !== 'OK') throw new Error(data.message);

      const chat = data.chat;
      setParticipants(chat.participants);
      const group = chat.participants.length > 2 || chat.type === 'group';
      setIsGroup(group);

      if (group) {
        if (chat.name) { setChatName(chat.name); setCustomName(true); }
        else {
          const others = chat.participants.filter(p => p.username !== currentUser).map(p => p.username).sort().join(', ');
          setChatName(others.length > 50 ? others.substring(0, 47) + '...' : others);
          setCustomName(false);
        }
      } else {
        const other = chat.participants.find(p => p.username !== currentUser);
        setChatName(other?.username || 'Unknown');
      }

      // Sync counter for direct chats
      if (!group && chat.messages?.length > 0) {
        let highest = 0;
        for (const msg of chat.messages) {
          if (msg.message) { try { const e = JSON.parse(msg.message); if (e.counter > highest) highest = e.counter; } catch {} }
        }
        const dc = cryptoManager.getDirectCrypto();
        dc.setCounter(chatId.toString(), highest + 1);
        const conv = cryptoManager.getConversation(chatId);
        if (conv) conv.nextCounter = highest + 1;
      }

      setMessages(chat.messages || []);

      // Batch decrypt all messages using worker
      if (chat.messages?.length > 0) {
        const results = await cryptoManager.decryptMessageBatch(chatId, chat.messages);
        const map = new Map();
        for (let i = 0; i < results.length; i++) {
          const key = `${chat.messages[i].timestamp}-${i}`;
          map.set(key, results[i].plaintext || `[${results[i].error || 'Failed to decrypt'}]`);
        }
        setDecryptedTexts(map);
      }

      setLoading(false);
      setTimeout(() => { if (containerRef.current) containerRef.current.scrollTop = containerRef.current.scrollHeight; }, 50);
    } catch (error) {
      showMessage('Error loading chat data', true);
      setLoading(false);
    }
  };

  const handleNewMessage = useCallback((data) => {
    setMessages(prev => {
      const newMsg = { sender: data.sender, message: JSON.stringify(data.encrypted_message), timestamp: data.timestamp };
      const newMsgs = [...prev, newMsg];
      // Decrypt the new message on main thread (single message, fast)
      const key = `${data.timestamp}-${newMsgs.length - 1}`;
      try {
        const text = cryptoManager.decryptMessage(chatId, data.encrypted_message);
        setDecryptedTexts(prev => new Map(prev).set(key, text));
      } catch {
        setDecryptedTexts(prev => new Map(prev).set(key, '[Failed to decrypt]'));
      }
      return newMsgs;
    });
    setTimeout(() => { if (containerRef.current) containerRef.current.scrollTop = containerRef.current.scrollHeight; }, 50);
  }, [chatId, cryptoManager]);

  const handleMessagesReencrypted = useCallback(async () => {
    // Another member performed re-encryption after a membership change.
    // Reload all messages from server so we decrypt under the new epoch.
    console.log('[ChatPage] Reloading after re-encryption');
    await loadChatData();
  }, [loadChatData]);

  useWebSocket(chatId, handleNewMessage, handleMessagesReencrypted);

  const handleSend = async (e) => {
    e.preventDefault();
    const text = messageText.trim();
    if (!text) return;

    try {
      const isGroupChat = cryptoManager.isGroupChat(chatId);
      let encryptedMessage, counter;

      if (isGroupChat) {
        encryptedMessage = await cryptoManager.encryptMessage(chatId, text, 0);
        counter = encryptedMessage.counter;
      } else {
        const dc = cryptoManager.getDirectCrypto();
        counter = dc.getCurrentCounter(chatId.toString());
        encryptedMessage = await cryptoManager.encryptMessage(chatId, text, counter);
      }

      await apiSendMessage(chatId, encryptedMessage, counter, isGroupChat);

      if (!isGroupChat) {
        const dc = cryptoManager.getDirectCrypto();
        dc.incrementCounter(chatId.toString());
        const convState = cryptoManager.getConversation(chatId);
        if (convState) convState.nextCounter = counter + 1;
      }
      setMessageText('');
    } catch (error) {
      showMessage('Error sending message: ' + error.message, true);
    }
  };

  const getDecryptedText = (msg, index) => {
    const key = `${msg.timestamp}-${index}`;
    if (decryptedTexts.has(key)) return decryptedTexts.get(key);
    // Fallback: decrypt on main thread
    if (!msg.message) return '[Invalid message format]';
    try { return cryptoManager.decryptMessage(chatId, JSON.parse(msg.message)); }
    catch { return '[Failed to decrypt]'; }
  };

  const charCount = messageText.length;

  return (
    <div className="fixed inset-0 flex flex-col bg-gray-100">
      {/* Header */}
      <div className="bg-gray-800 shadow-md flex-shrink-0" style={{ padding: '0.75rem 1rem' }}>
        <div className="flex items-center justify-between">
          <div className="flex items-center flex-grow">
            <a href="/chat" onClick={e => { e.preventDefault(); navigate('/chat'); }} className="text-white hover:text-gray-300 flex-shrink-0" style={{ marginRight: '0.75rem' }}>
              <svg style={{ width: '1.5rem', height: '1.5rem' }} fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M10 19l-7-7m0 0l7-7m-7 7h18"></path></svg>
            </a>
            <div className="flex-grow">
              <div className="flex items-center">
                <h2 id="chat-name" className="font-bold text-white" style={{ fontSize: '1.25rem' }} data-custom={customName ? '1' : '0'} data-chat-id={chatId} data-is-group={isGroup ? '1' : '0'}>{chatName}</h2>
                {isGroup && <button id="edit-name-btn" onClick={() => setShowEditModal(true)} className="text-gray-400 hover:text-white" style={{ marginLeft: '0.5rem' }} title="Edit group name">
                  <svg style={{ width: '1.25rem', height: '1.25rem' }} fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M15.232 5.232l3.536 3.536m-2.036-5.036a2.5 2.5 0 113.536 3.536L6.5 21.036H3v-3.572L16.732 3.732z"></path></svg>
                </button>}
              </div>
              <p id="chat-header-participants" className="text-gray-400" style={{ fontSize: '0.875rem' }}>{isGroup ? `${participants.length} members` : ''}</p>
            </div>
          </div>
          {isGroup && <button id="manage-users-btn" onClick={() => setShowManageModal(true)} className="text-white hover:text-gray-300" title="Manage members">
            <svg style={{ width: '1.5rem', height: '1.5rem' }} fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M12 4.354a4 4 0 110 5.292M15 21H3v-1a6 6 0 0112 0v1zm0 0h6v-1a6 6 0 00-9-5.197M13 7a4 4 0 11-8 0 4 4 0 018 0z"></path></svg>
          </button>}
        </div>
      </div>

      {/* Messages */}
      <div id="chat-container" ref={containerRef} className="flex-grow overflow-y-auto min-h-0" style={{ padding: '1rem' }}>
        {loading ? (
          <div className="flex justify-center items-center h-full"><svg className="animate-spin text-gray-500" style={{ height: '2rem', width: '2rem' }} fill="none" viewBox="0 0 24 24"><circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4"></circle><path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path></svg></div>
        ) : messages.length === 0 ? (
          <div id="empty-chat-message" className="flex justify-center items-center h-full text-gray-500">No messages yet. Start the conversation!</div>
        ) : (
          (() => {
            let globalIndex = 0;
            return Object.entries(groupMessagesByDate(messages)).map(([header, msgs]) => (
              <React.Fragment key={header}>
                <div className="flex items-center justify-center" style={{ margin: '1rem 0' }}><div className="bg-gray-300 text-gray-700 rounded-full font-medium date-header" style={{ padding: '0.25rem 0.75rem', fontSize: '0.75rem' }}>{header}</div></div>
                {msgs.map((msg) => {
                  const idx = globalIndex++;
                  const text = getDecryptedText(msg, idx);
                  const isOwn = msg.sender === currentUser;
                  const time = new Date(msg.timestamp * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
                  return (
                    <div key={`msg-${idx}`} className={`message-item ${isOwn ? 'text-right' : 'text-left'}`} style={{ marginBottom: '1rem' }} data-timestamp={msg.timestamp}>
                      <div className={`inline-block rounded-lg ${isOwn ? 'bg-blue-500 text-white' : 'bg-gray-300 text-gray-800 shadow'}`} style={{ padding: '0.5rem 1rem', maxWidth: '80%', wordWrap: 'break-word', wordBreak: 'break-word', textAlign: 'left' }}>
                        <p style={{ margin: 0 }}>{escapeHtml(text)}</p>
                        <span className="block text-right opacity-75" style={{ fontSize: '0.75rem', marginTop: '0.25rem' }}>{time}</span>
                      </div>
                      {!isOwn && isGroup && <div className="text-gray-400" style={{ fontSize: '0.75rem', marginTop: '0.25rem' }}>{escapeHtml(msg.sender)}</div>}
                    </div>
                  );
                })}
              </React.Fragment>
            ));
          })()
        )}
      </div>

      {/* Input */}
      <div className="bg-white border-t border-gray-200 flex-shrink-0" style={{ padding: '0.75rem 1rem' }}>
        <form id="send-form" className="flex items-end" style={{ gap: '0.5rem' }} onSubmit={handleSend}>
          <div className="flex-grow relative">
            <textarea ref={textareaRef} id="message" className="text-black border border-gray-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-500 resize-none overflow-hidden" style={{ width: '100%', padding: '0.5rem 1rem', minHeight: '2.5rem', maxHeight: '7.5rem' }} placeholder="Type a message..." maxLength="500" rows="1" required value={messageText} onChange={e => setMessageText(e.target.value)} onKeyPress={e => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); handleSend(e); } }} />
            {charCount > 400 && <div id="char-counter" className={`absolute pointer-events-none ${charCount >= 500 ? 'text-red-500' : 'text-gray-400'}`} style={{ bottom: '0.25rem', right: '0.5rem', fontSize: '0.75rem' }}>{charCount}/500</div>}
          </div>
          <button type="submit" className="bg-blue-500 hover:bg-blue-600 text-white rounded-full transition duration-200" style={{ padding: '0.5rem', marginBottom: '0.125rem' }}>
            <svg style={{ width: '1.5rem', height: '1.5rem' }} fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M12 19l9 2-9-18-9 18 9-2zm0 0v-8"></path></svg>
          </button>
        </form>
      </div>

      {showEditModal && <EditNameModal chatId={chatId} currentName={customName ? chatName : ''} participants={participants} currentUser={currentUser} onClose={() => setShowEditModal(false)} onSave={(name) => { setChatName(name || participants.filter(p => p.username !== currentUser).map(p => p.username).sort().join(', ')); setCustomName(!!name); setShowEditModal(false); }} />}
      {showManageModal && <ManageUsersModal chatId={chatId} participants={participants} currentUser={currentUser} cryptoManager={cryptoManager} onClose={() => setShowManageModal(false)} onUpdate={setParticipants} />}
    </div>
  );
}