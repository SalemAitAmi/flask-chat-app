import React, { useState, useEffect } from 'react';
import { useAuth } from '@context/AuthContext.jsx';
import { useCrypto } from '@context/CryptoContext.jsx';
import { useApp } from '@context/AppContext.jsx';
import { createChat, fetchPublicKey, uploadGroupTreeState } from '@services/api.js';
import * as cryptoUtils from '@crypto/utils.js';

export default function NewChatPage({ navigate }) {
  const { currentUser } = useAuth();
  const { cryptoManager, isInitialized, initialize } = useCrypto();
  const { showMessage } = useApp();
  const [recipients, setRecipients] = useState([]);
  const [inputValue, setInputValue] = useState('');
  const [isSubmitting, setIsSubmitting] = useState(false);

  useEffect(() => {
    if (!isInitialized && currentUser) initialize(currentUser);
  }, [isInitialized, currentUser, initialize]);

  const addRecipient = (username) => {
    if (!username || recipients.includes(username)) return;
    if (recipients.length >= 15) { showMessage('Maximum 16 participants allowed', true); return; }
    setRecipients([...recipients, username]);
  };

  const removeRecipient = (username) => {
    setRecipients(recipients.filter(r => r !== username));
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
    if (final) { addRecipient(final); setInputValue(''); }

    const allRecipients = final ? [...recipients, final] : recipients;
    if (allRecipients.length === 0) { showMessage('Please add at least one recipient', true); return; }

    setIsSubmitting(true);
    try {
      if (!cryptoManager.isInitialized()) {
        const ready = await initialize(currentUser);
        if (!ready) throw new Error('Failed to initialize encryption');
      }

      const isGroupChat = allRecipients.length > 1;
      const chatId = await createChat(allRecipients, isGroupChat);

      if (isGroupChat) {
        await initializeGroupEncryption(chatId, allRecipients);
      }

      navigate(`/chat/${chatId}`);
    } catch (error) {
      showMessage('Error creating chat: ' + error.message, true);
      setIsSubmitting(false);
    }
  };

  const initializeGroupEncryption = async (chatId, participantUsernames) => {
    const myKeyPair = cryptoManager.getKeyPair();
    const myUsername = cryptoManager.getUsername();
    const members = [{ id: myUsername, publicKey: myKeyPair.publicKey, privateKey: myKeyPair.privateKey }];
    const preKeyBundles = new Map();

    for (const username of participantUsernames) {
      try {
        const data = await fetchPublicKey(username);
        if (data.status === 'OK' && data.public_key_bundle) {
          const bundle = data.public_key_bundle;
          members.push({ id: username, publicKey: cryptoUtils.hexToBytes(bundle.identity_key), privateKey: null });
          if (bundle.signed_pre_key || bundle.one_time_pre_keys?.length > 0) preKeyBundles.set(username, bundle);
        }
      } catch {}
    }

    const groupCrypto = cryptoManager.getGroupCrypto();
    await groupCrypto.initializeGroup(chatId.toString(), members, myKeyPair, preKeyBundles);
    const treeState = groupCrypto.getTreeState(chatId.toString());
    await uploadGroupTreeState(chatId, treeState);
  };

  const hintText = recipients.length === 0 ? 'Type usernames and press space to add them. You can add multiple users to create a group chat.' : recipients.length === 1 ? 'Add more recipients to create a group chat, or submit to create a direct chat.' : `Creating group chat with ${recipients.length} recipients (${recipients.length + 1} total including you).`;

  return (
    <div className="mx-auto" style={{ maxWidth: '32rem', marginTop: '2.5rem', padding: '0 1rem' }}>
      <div data-username={currentUser} className="hidden"></div>
      <div className="bg-gray-800 rounded-lg shadow-xl overflow-hidden">
        <div className="flex items-center border-b border-gray-700" style={{ padding: '1rem' }}>
          <a href="/chat" onClick={e => { e.preventDefault(); navigate('/chat'); }} className="text-white hover:text-gray-300" style={{ marginRight: '0.75rem' }}>
            <svg style={{ width: '1.25rem', height: '1.25rem' }} fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M10 19l-7-7m0 0l7-7m-7 7h18"></path></svg>
          </a>
          <h1 className="font-bold text-white" style={{ fontSize: '1.25rem' }}>Start New Conversation</h1>
        </div>
        <div style={{ padding: '1.25rem 1.5rem' }}>
          <form id="new-chat-form" onSubmit={handleSubmit}>
            <div style={{ marginBottom: '1.5rem' }}>
              <label htmlFor="recipient-input" className="block text-gray-300 font-medium" style={{ fontSize: '0.875rem', marginBottom: '0.5rem' }}>Recipients</label>
              <div className="bg-gray-700 rounded-md flex flex-wrap items-center" style={{ padding: '0.5rem 0.75rem', minHeight: '2.625rem' }}>
                <div id="recipient-container" className={`flex flex-wrap ${recipients.length > 0 ? '' : 'hidden'}`} style={{ marginRight: '0.5rem' }}>
                  {recipients.map(r => (
                    <div key={r} className="bg-blue-500 text-white rounded-md flex items-center" style={{ padding: '0.25rem 0.5rem', marginRight: '0.5rem', marginBottom: '0.25rem' }}>
                      <span>{r}</span>
                      <button type="button" className="focus:outline-none" style={{ marginLeft: '0.25rem' }} onClick={() => removeRecipient(r)}>
                        <svg style={{ width: '1rem', height: '1rem' }} fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M6 18L18 6M6 6l12 12"></path></svg>
                      </button>
                    </div>
                  ))}
                </div>
                <input type="text" id="recipient-input" className="flex-grow bg-transparent text-white focus:outline-none placeholder-gray-400" placeholder="Type username and press space..." autoComplete="off" value={inputValue} onChange={e => setInputValue(e.target.value)} onKeyDown={handleKeyDown} />
              </div>
              <p id="recipient-hint" className="text-gray-400" style={{ marginTop: '0.5rem', fontSize: '0.875rem' }}>{hintText}</p>
            </div>
            <div className="flex justify-end" style={{ gap: '0.75rem' }}>
              <a href="/chat" onClick={e => { e.preventDefault(); navigate('/chat'); }} className="bg-gray-600 hover:bg-gray-700 text-white font-medium rounded-md transition duration-200" style={{ padding: '0.5rem 1rem' }}>Cancel</a>
              <button type="submit" className="bg-blue-500 hover:bg-blue-600 text-white font-medium rounded-md transition duration-200" style={{ padding: '0.5rem 1rem' }} disabled={isSubmitting}>{isSubmitting ? 'Creating...' : 'Create Chat'}</button>
            </div>
          </form>
        </div>
      </div>
    </div>
  );
}