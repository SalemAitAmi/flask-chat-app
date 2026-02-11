import React, { useState } from 'react';
import { addUserToChat, removeUserFromChat, fetchPublicKey } from '@services/api.js';
import { useApp } from '@context/AppContext.jsx';
import * as cryptoUtils from '@crypto/utils.js';

export default function ManageUsersModal({ chatId, participants, currentUser, cryptoManager, onClose, onUpdate }) {
  const [addInput, setAddInput] = useState('');
  const [isProcessing, setIsProcessing] = useState(false);
  const { showMessage } = useApp();

  const handleRemove = async (username) => {
    if (!confirm(`Remove ${username} from this group?`)) return;
    setIsProcessing(true);
    try {
      const data = await removeUserFromChat(chatId, username);
      if (data.status === 'OK') {
        const updated = participants.filter(p => p.username !== username);
        onUpdate(updated);
        try {
          // Use the orchestrated remove that handles re-encryption
          await cryptoManager.removeGroupMember(chatId, username);
        } catch (e) {
          console.warn('[ManageUsers] Crypto remove failed:', e);
        }
        showMessage(`${username} removed from group`);
      } else {
        showMessage('Error: ' + data.message, true);
      }
    } catch {
      showMessage('Error removing member', true);
    } finally {
      setIsProcessing(false);
    }
  };

  const handleAdd = async () => {
    const username = addInput.trim();
    if (!username) { showMessage('Please enter a username', true); return; }
    if (participants.some(p => p.username === username)) {
      showMessage('User is already in this group', true); return;
    }
    if (participants.length >= 16) {
      showMessage('Group is at maximum capacity (16 members)', true); return;
    }

    setIsProcessing(true);
    try {
      const pkData = await fetchPublicKey(username);
      if (pkData.status !== 'OK' || !pkData.public_key_bundle) {
        showMessage('User not found or has no encryption keys', true); return;
      }

      const data = await addUserToChat(chatId, username);
      if (data.status === 'OK') {
        const updated = [...participants, { username }];
        onUpdate(updated);
        try {
          const bundle = pkData.public_key_bundle;
          const publicKey = cryptoUtils.hexToBytes(bundle.identity_key);
          // Use the orchestrated add that handles re-encryption
          await cryptoManager.addGroupMember(
            chatId,
            { id: username, publicKey },
            bundle
          );
        } catch (e) {
          console.warn('[ManageUsers] Crypto add failed:', e);
        }
        setAddInput('');
        showMessage(`${username} added to group`);
      } else {
        showMessage('Error: ' + data.message, true);
      }
    } catch {
      showMessage('Error adding member', true);
    } finally {
      setIsProcessing(false);
    }
  };

  return (
    <div id="manage-users-modal" className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50" onClick={e => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="bg-gray-800 rounded-lg mx-4 overflow-y-auto" style={{ maxWidth: '28rem', width: '100%', padding: '1.5rem', maxHeight: '80vh' }}>
        <h3 className="font-bold text-white" style={{ fontSize: '1.125rem', marginBottom: '1rem' }}>Manage Group Members</h3>
        <div style={{ marginBottom: '1.5rem' }}>
          <h4 className="font-semibold text-gray-300" style={{ fontSize: '0.875rem', marginBottom: '0.5rem' }}>Current Members</h4>
          <div id="current-members-list" style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
            {participants.map(p => (
              <div key={p.username} className="flex items-center justify-between bg-gray-700 rounded" style={{ padding: '0.5rem 0.75rem' }}>
                <span className="text-white">{p.username}{p.username === currentUser ? ' (You)' : ''}</span>
                {p.username !== currentUser && participants.length > 3 && !isProcessing && (
                  <button className="remove-member-btn text-red-400 hover:text-red-300" style={{ fontSize: '0.875rem' }} onClick={() => handleRemove(p.username)}>Remove</button>
                )}
              </div>
            ))}
          </div>
        </div>
        <div style={{ marginBottom: '1rem' }}>
          <h4 className="font-semibold text-gray-300" style={{ fontSize: '0.875rem', marginBottom: '0.5rem' }}>Add Member</h4>
          <div className="flex" style={{ gap: '0.5rem' }}>
            <input type="text" id="add-member-input" className="flex-1 border border-gray-600 rounded-md bg-gray-700 text-white focus:outline-none focus:ring-2 focus:ring-blue-500" style={{ padding: '0.5rem 0.75rem' }} placeholder="Enter username" value={addInput} onChange={e => setAddInput(e.target.value)} onKeyPress={e => { if (e.key === 'Enter' && !isProcessing) handleAdd(); }} disabled={isProcessing} />
            <button id="add-member-btn" onClick={handleAdd} className="bg-blue-500 hover:bg-blue-600 text-white rounded" style={{ padding: '0.5rem 1rem' }} disabled={isProcessing}>
              {isProcessing ? '...' : 'Add'}
            </button>
          </div>
        </div>
        <button id="close-manage-users-btn" onClick={onClose} className="bg-gray-500 hover:bg-gray-600 text-white rounded" style={{ width: '100%', padding: '0.5rem 1rem' }} disabled={isProcessing}>Close</button>
      </div>
    </div>
  );
}