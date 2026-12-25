import React, { useState } from 'react';
import { useApp } from '@context/AppContext.jsx';
import { MAX_MEMBERS, MIN_MEMBERS, GROUP_THRESHOLD } from '@crypto/index.js';

/**
 * Members list. Only the creator (canManage) can add or remove; membership changes are
 * signed commits that the server mirrors (ARCHITECTURE.md §3.7). Adding to a direct chat
 * promotes it to a group; removing down to two members demotes it to a direct chat.
 */
export default function ManageUsersModal({ chatId, participants, currentUser, creator, canManage, kind, cryptoManager, onClose, onUpdate }) {
  const [addInput, setAddInput] = useState('');
  const [isProcessing, setIsProcessing] = useState(false);
  const { showMessage } = useApp();

  const run = async (fn, successText) => {
    setIsProcessing(true);
    try {
      onUpdate(await fn());
      showMessage(successText);
    } catch (e) {
      showMessage('Error: ' + e.message, true);
    } finally {
      setIsProcessing(false);
    }
  };

  const handleRemove = (username) => {
    const demotes = participants.length - 1 < GROUP_THRESHOLD;
    if (!confirm(`Remove ${username}?${demotes ? ' This chat will become a direct chat.' : ''}`)) return;
    run(() => cryptoManager.removeMember(chatId, username), `${username} removed`);
  };

  const handleAdd = () => {
    const username = addInput.trim();
    if (!username) { showMessage('Please enter a username', true); return; }
    if (participants.some(p => p.username === username)) { showMessage('User is already a member', true); return; }
    if (participants.length >= MAX_MEMBERS) { showMessage(`Maximum ${MAX_MEMBERS} members`, true); return; }
    run(async () => { const v = await cryptoManager.addMember(chatId, username); setAddInput(''); return v; }, `${username} added`);
  };

  return (
    <div id="manage-users-modal" className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50" onClick={e => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="bg-gray-800 rounded-lg mx-4 overflow-y-auto" style={{ maxWidth: '28rem', width: '100%', padding: '1.5rem', maxHeight: '80vh' }}>
        <h3 className="font-bold text-white" style={{ fontSize: '1.125rem', marginBottom: '1rem' }}>{canManage ? 'Manage Members' : 'Members'}</h3>
        <div id="current-members-list" style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem', marginBottom: '1.5rem' }}>
          {participants.map(p => (
            <div key={p.username} className="flex items-center justify-between bg-gray-700 rounded" style={{ padding: '0.5rem 0.75rem' }} data-member={p.username}>
              <span className="text-white">{p.username}{p.username === currentUser ? ' (You)' : ''}{p.username === creator ? ' · creator' : ''}</span>
              {canManage && p.username !== currentUser && participants.length > MIN_MEMBERS && !isProcessing && (
                <button className="remove-member-btn text-red-400 hover:text-red-300" style={{ fontSize: '0.875rem' }} onClick={() => handleRemove(p.username)}>Remove</button>
              )}
            </div>
          ))}
        </div>
        {canManage ? (
          <>
            <h4 className="font-semibold text-gray-300" style={{ fontSize: '0.875rem', marginBottom: '0.5rem' }}>Add Member</h4>
            {kind === 'direct' && <p id="promotion-hint" className="text-gray-400" style={{ fontSize: '0.75rem', marginBottom: '0.5rem' }}>Adding someone turns this direct chat into a group. They will not see messages sent before they joined.</p>}
            <div className="flex" style={{ gap: '0.5rem', marginBottom: '1rem' }}>
              <input type="text" id="add-member-input" className="flex-1 border border-gray-600 rounded-md bg-gray-700 text-white" style={{ padding: '0.5rem 0.75rem' }} placeholder="Enter username" value={addInput} onChange={e => setAddInput(e.target.value)} onKeyPress={e => { if (e.key === 'Enter' && !isProcessing) handleAdd(); }} disabled={isProcessing} />
              <button id="add-member-btn" onClick={handleAdd} className="bg-blue-500 hover:bg-blue-600 text-white rounded" style={{ padding: '0.5rem 1rem' }} disabled={isProcessing}>{isProcessing ? '...' : 'Add'}</button>
            </div>
          </>
        ) : (
          <p id="members-readonly-note" className="text-gray-400" style={{ fontSize: '0.875rem', marginBottom: '1rem' }}>Only {creator} can add or remove members.</p>
        )}
        <button id="close-manage-users-btn" onClick={onClose} className="bg-gray-500 hover:bg-gray-600 text-white rounded" style={{ width: '100%', padding: '0.5rem 1rem' }} disabled={isProcessing}>Close</button>
      </div>
    </div>
  );
}