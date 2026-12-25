import React, { useState, useEffect, useRef, useCallback } from 'react';
import { useAuth } from '@context/AuthContext.jsx';
import { useCrypto } from '@context/CryptoContext.jsx';
import { useApp } from '@context/AppContext.jsx';
import { useWebSocket } from '@hooks/useWebSocket.js';
import { groupMessagesByDate } from '@utils/date.js';
import { api } from '@services/api.js';
import EditNameModal from './modals/EditNameModal.jsx';
import ManageUsersModal from './modals/ManageUsersModal.jsx';

function blockedReason(view) {
  switch (view.status) {
    case 'ready': return null;
    case 'removed': return 'You are no longer a member of this chat.';
    case 'empty': return `Waiting for ${view.creator} to set up encryption for this chat.`;
    case 'error': return view.error;
    default: return `Encryption state: ${view.status}`;
  }
}

export default function ChatPage({ chatId, navigate }) {
  const { currentUser } = useAuth();
  const { cryptoManager, isInitialized, initialize } = useCrypto();
  const { showMessage } = useApp();
  const [messages, setMessages] = useState([]);
  const [hiddenCount, setHiddenCount] = useState(0);      // messages from before I joined (history boundary)
  const [conv, setConv] = useState(null);                 // cryptoManager conversation view
  const [customName, setCustomName] = useState(null);
  const [loading, setLoading] = useState(true);
  const [blocked, setBlocked] = useState(null);
  const [messageText, setMessageText] = useState('');
  const [showEditModal, setShowEditModal] = useState(false);
  const [showManageModal, setShowManageModal] = useState(false);
  const containerRef = useRef(null);

  const isGroup = conv?.kind === 'group';
  const participants = conv?.participants || [];
  const others = participants.filter(p => p.username !== currentUser).map(p => p.username).sort();
  const joined = others.join(', ');
  const chatName = isGroup ? (customName || (joined.length > 50 ? joined.substring(0, 47) + '...' : joined)) : (others[0] || 'Unknown');

  const scrollToBottom = () => setTimeout(() => { if (containerRef.current) containerRef.current.scrollTop = containerRef.current.scrollHeight; }, 50);

  const applyView = useCallback((view) => { setConv(view); setBlocked(blockedReason(view)); }, []);

  const load = useCallback(async () => {
    try {
      const { chat, conversation } = await cryptoManager.loadChat(chatId);
      setCustomName(chat.name || null);
      applyView(conversation);
      const opened = await cryptoManager.openBatch(chatId, chat.messages);
      let hidden = 0;
      const visible = [];
      chat.messages.forEach((m, i) => {
        const r = opened[i];
        if (r.code === 'EPOCH_UNAVAILABLE') { hidden++; return; }
        visible.push({ ...m, text: r.plaintext ?? `[${r.error}]` });
      });
      setMessages(visible);
      setHiddenCount(hidden);
    } catch (e) {
      setBlocked(e.code === 'FORBIDDEN' ? 'You are no longer a member of this chat.' : `Error loading chat: ${e.message}`);
    } finally {
      setLoading(false);
      scrollToBottom();
    }
  }, [chatId, cryptoManager, applyView]);

  useEffect(() => {
    if (!currentUser || !chatId) return;
    (async () => {
      if (!isInitialized && !(await initialize(currentUser))) { showMessage('E2E encryption setup required', true); return; }
      await load();
    })();
  }, [currentUser, chatId, isInitialized]);   // eslint-disable-line react-hooks/exhaustive-deps

  const onNewMessage = useCallback(async (data) => {
    let text;
    try { text = await cryptoManager.openLive(chatId, data.envelope); }
    catch (e) { if (e.code === 'EPOCH_UNAVAILABLE') return; text = `[${e.message}]`; }
    setMessages(prev => prev.some(m => m.id === data.id) ? prev : [...prev, { ...data, text }].sort((a, b) => a.seq - b.seq));
    scrollToBottom();
  }, [chatId, cryptoManager]);

  const onEpoch = useCallback(async (data) => {
    if (data.committer === currentUser) return;
    const v = await cryptoManager.handleEpochEvent(chatId).catch(() => null);
    if (v) applyView(v);
  }, [chatId, cryptoManager, currentUser, applyView]);

  const onRemoved = useCallback(() => {
    cryptoManager.forgetConversation(chatId);
    setBlocked('You were removed from this chat.');
  }, [chatId, cryptoManager]);

  const onRenamed = useCallback((data) => setCustomName(data.new_name || null), []);

  useWebSocket(chatId, { onNewMessage, onEpoch, onRemoved, onRenamed });

  const handleSend = async (e) => {
    e.preventDefault();
    const text = messageText.trim();
    if (!text || blocked) return;
    try {
      const envelope = cryptoManager.seal(chatId, text);
      const resp = await api.sendMessage(chatId, envelope);
      if (resp.status !== 'OK') throw new Error(resp.message || 'send failed');
      setMessageText('');
    } catch (error) {
      showMessage('Error sending message: ' + error.message, true);
    }
  };

  const canOpenMembers = conv?.status === 'ready' && (isGroup || conv?.isCreator);
  const charCount = messageText.length;

  return (
    <div className="fixed inset-0 flex flex-col bg-gray-100">
      <div className="bg-gray-800 shadow-md flex-shrink-0" style={{ padding: '0.75rem 1rem' }}>
        <div className="flex items-center justify-between">
          <div className="flex items-center flex-grow">
            <a href="/chat" onClick={e => { e.preventDefault(); navigate('/chat'); }} className="text-white hover:text-gray-300 flex-shrink-0" style={{ marginRight: '0.75rem' }}>←</a>
            <div className="flex-grow">
              <div className="flex items-center">
                <h2 id="chat-name" className="font-bold text-white" style={{ fontSize: '1.25rem' }} data-custom={customName && isGroup ? '1' : '0'} data-chat-id={chatId} data-is-group={isGroup ? '1' : '0'} data-epoch={conv?.epoch ?? ''} data-creator={conv?.creator ?? ''}>{chatName}</h2>
                {isGroup && <button id="edit-name-btn" onClick={() => setShowEditModal(true)} className="text-gray-400 hover:text-white" style={{ marginLeft: '0.5rem' }} title="Edit group name">✎</button>}
              </div>
              <p id="chat-header-participants" className="text-gray-400" style={{ fontSize: '0.875rem' }}>{isGroup ? `${participants.length} members` : ''}</p>
            </div>
          </div>
          {canOpenMembers && <button id="manage-users-btn" onClick={() => setShowManageModal(true)} className="text-white hover:text-gray-300" title={conv?.isCreator ? 'Manage members' : 'Members'}>👥</button>}
        </div>
      </div>

      {blocked && <div id="chat-banner" className="bg-yellow-600 text-white" style={{ padding: '0.5rem 1rem' }}>{blocked}</div>}

      <div id="chat-container" ref={containerRef} className="flex-grow overflow-y-auto min-h-0" style={{ padding: '1rem' }}>
        {hiddenCount > 0 && (
          <div id="history-boundary-notice" className="text-center text-gray-500" style={{ fontSize: '0.75rem', marginBottom: '1rem' }}>
            {hiddenCount} earlier message{hiddenCount === 1 ? ' was' : 's were'} sent before you joined and {hiddenCount === 1 ? 'is' : 'are'} not shared with you.
          </div>
        )}
        {loading ? (
          <div className="flex justify-center items-center h-full text-gray-500">Loading…</div>
        ) : messages.length === 0 ? (
          <div id="empty-chat-message" className="flex justify-center items-center h-full text-gray-500">No messages yet. Start the conversation!</div>
        ) : Object.entries(groupMessagesByDate(messages)).map(([header, msgs]) => (
          <React.Fragment key={header}>
            <div className="flex items-center justify-center" style={{ margin: '1rem 0' }}><div className="bg-gray-300 text-gray-700 rounded-full font-medium date-header" style={{ padding: '0.25rem 0.75rem', fontSize: '0.75rem' }}>{header}</div></div>
            {msgs.map((msg) => {
              const isOwn = msg.sender === currentUser;
              const time = new Date(msg.timestamp * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
              return (
                <div key={msg.id ?? msg.seq} className={`message-item ${isOwn ? 'text-right' : 'text-left'}`} style={{ marginBottom: '1rem' }} data-seq={msg.seq}>
                  <div className={`inline-block rounded-lg ${isOwn ? 'bg-blue-500 text-white' : 'bg-gray-300 text-gray-800 shadow'}`} style={{ padding: '0.5rem 1rem', maxWidth: '80%', wordBreak: 'break-word', textAlign: 'left' }}>
                    <p style={{ margin: 0 }}>{msg.text}</p>
                    <span className="block text-right opacity-75" style={{ fontSize: '0.75rem', marginTop: '0.25rem' }}>{time}</span>
                  </div>
                  {!isOwn && isGroup && <div className="text-gray-400" style={{ fontSize: '0.75rem', marginTop: '0.25rem' }}>{msg.sender}</div>}
                </div>
              );
            })}
          </React.Fragment>
        ))}
      </div>

      <div className="bg-white border-t border-gray-200 flex-shrink-0" style={{ padding: '0.75rem 1rem' }}>
        <form id="send-form" className="flex items-end" style={{ gap: '0.5rem' }} onSubmit={handleSend}>
          <div className="flex-grow relative">
            <textarea id="message" className="text-black border border-gray-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-500 resize-none" style={{ width: '100%', padding: '0.5rem 1rem', minHeight: '2.5rem', maxHeight: '7.5rem' }} placeholder={blocked ? 'Messaging unavailable' : 'Type a message...'} maxLength="500" rows="1" disabled={!!blocked} value={messageText} onChange={e => setMessageText(e.target.value)} onKeyPress={e => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); handleSend(e); } }} />
            {charCount > 400 && <div id="char-counter" className={`absolute ${charCount >= 500 ? 'text-red-500' : 'text-gray-400'}`} style={{ bottom: '0.25rem', right: '0.5rem', fontSize: '0.75rem' }}>{charCount}/500</div>}
          </div>
          <button type="submit" className="bg-blue-500 hover:bg-blue-600 text-white rounded-full" style={{ padding: '0.5rem 1rem' }} disabled={!!blocked}>Send</button>
        </form>
      </div>

      {showEditModal && <EditNameModal chatId={chatId} currentName={customName || ''} onClose={() => setShowEditModal(false)} onSave={(name) => { setCustomName(name || null); setShowEditModal(false); }} />}
      {showManageModal && conv && (
        <ManageUsersModal chatId={chatId} participants={participants} currentUser={currentUser} creator={conv.creator}
          canManage={conv.isCreator} kind={conv.kind} cryptoManager={cryptoManager}
          onClose={() => setShowManageModal(false)} onUpdate={applyView} />
      )}
    </div>
  );
}