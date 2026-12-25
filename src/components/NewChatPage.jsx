import React, { useState, useEffect } from 'react';
import { useAuth } from '@context/AuthContext.jsx';
import { useCrypto } from '@context/CryptoContext.jsx';
import { useApp } from '@context/AppContext.jsx';
import { MAX_MEMBERS } from '@crypto/index.js';

export default function NewChatPage({ navigate }) {
  const { currentUser } = useAuth();
  const { cryptoManager, isInitialized, initialize } = useCrypto();
  const { showMessage } = useApp();
  const [recipients, setRecipients] = useState([]);
  const [inputValue, setInputValue] = useState('');
  const [isSubmitting, setIsSubmitting] = useState(false);

  useEffect(() => { if (!isInitialized && currentUser) initialize(currentUser); }, [isInitialized, currentUser, initialize]);

  const addRecipient = (username) => {
    if (!username || recipients.includes(username) || username === currentUser) return;
    if (recipients.length >= MAX_MEMBERS - 1) { showMessage(`Maximum ${MAX_MEMBERS} participants allowed`, true); return; }
    setRecipients([...recipients, username]);
  };

  const handleKeyDown = (e) => {
    if (e.key === ' ' || e.key === 'Enter') {
      e.preventDefault();
      const val = inputValue.trim();
      if (val) { addRecipient(val); setInputValue(''); }
    }
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    const final = inputValue.trim();
    const all = final && !recipients.includes(final) ? [...recipients, final] : recipients;
    if (all.length === 0) { showMessage('Please add at least one recipient', true); return; }
    setIsSubmitting(true);
    try {
      if (!cryptoManager.isInitialized() && !(await initialize(currentUser))) throw new Error('Encryption not initialized');
      const chatId = await cryptoManager.createChat(all);
      navigate(`/chat/${chatId}`);
    } catch (error) {
      showMessage('Error creating chat: ' + error.message, true);
      setIsSubmitting(false);
    }
  };

  const hintText = recipients.length === 0
    ? 'Type usernames and press space to add them. Two or more recipients create a group chat.'
    : recipients.length === 1 ? 'Submit to create a direct chat (you can add people later), or add more recipients for a group.'
    : `Creating a group chat with ${recipients.length + 1} members including you. You will be its creator.`;

  return (
    <div className="mx-auto" style={{ maxWidth: '32rem', marginTop: '2.5rem', padding: '0 1rem' }}>
      <div data-username={currentUser} className="hidden"></div>
      <div className="bg-gray-800 rounded-lg shadow-xl overflow-hidden">
        <div className="flex items-center border-b border-gray-700" style={{ padding: '1rem' }}>
          <a href="/chat" onClick={e => { e.preventDefault(); navigate('/chat'); }} className="text-white hover:text-gray-300" style={{ marginRight: '0.75rem' }}>←</a>
          <h1 className="font-bold text-white" style={{ fontSize: '1.25rem' }}>Start New Conversation</h1>
        </div>
        <div style={{ padding: '1.25rem 1.5rem' }}>
          <form id="new-chat-form" onSubmit={handleSubmit}>
            <label htmlFor="recipient-input" className="block text-gray-300 font-medium" style={{ fontSize: '0.875rem', marginBottom: '0.5rem' }}>Recipients</label>
            <div className="bg-gray-700 rounded-md flex flex-wrap items-center" style={{ padding: '0.5rem 0.75rem', minHeight: '2.625rem' }}>
              <div id="recipient-container" className={`flex flex-wrap ${recipients.length > 0 ? '' : 'hidden'}`} style={{ marginRight: '0.5rem' }}>
                {recipients.map(r => (
                  <div key={r} className="bg-blue-500 text-white rounded-md flex items-center" style={{ padding: '0.25rem 0.5rem', marginRight: '0.5rem', marginBottom: '0.25rem' }}>
                    <span>{r}</span>
                    <button type="button" style={{ marginLeft: '0.35rem' }} onClick={() => setRecipients(recipients.filter(x => x !== r))}>×</button>
                  </div>
                ))}
              </div>
              <input type="text" id="recipient-input" className="flex-grow bg-transparent text-white focus:outline-none placeholder-gray-400" placeholder="Type username and press space..." autoComplete="off" value={inputValue} onChange={e => setInputValue(e.target.value)} onKeyDown={handleKeyDown} />
            </div>
            <p id="recipient-hint" className="text-gray-400" style={{ marginTop: '0.5rem', marginBottom: '1.5rem', fontSize: '0.875rem' }}>{hintText}</p>
            <div className="flex justify-end" style={{ gap: '0.75rem' }}>
              <a href="/chat" onClick={e => { e.preventDefault(); navigate('/chat'); }} className="bg-gray-600 hover:bg-gray-700 text-white font-medium rounded-md" style={{ padding: '0.5rem 1rem' }}>Cancel</a>
              <button type="submit" className="bg-blue-500 hover:bg-blue-600 text-white font-medium rounded-md" style={{ padding: '0.5rem 1rem' }} disabled={isSubmitting}>{isSubmitting ? 'Creating...' : 'Create Chat'}</button>
            </div>
          </form>
        </div>
      </div>
    </div>
  );
}