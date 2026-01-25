import React, { useState } from 'react';
import { updateChatName } from '@services/api.js';
import { useApp } from '@context/AppContext.jsx';

export default function EditNameModal({ chatId, currentName, onClose, onSave }) {
  const [name, setName] = useState(currentName);
  const { showMessage } = useApp();

  const handleSave = async () => {
    try {
      const data = await updateChatName(chatId, name.trim());
      if (data.status === 'OK') {
        onSave(name.trim());
        showMessage('Group name updated');
      } else {
        showMessage('Error updating name: ' + data.message, true);
      }
    } catch { showMessage('Error updating name', true); }
  };

  return (
    <div id="edit-name-modal" className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50" onClick={e => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="bg-gray-800 rounded-lg mx-4" style={{ maxWidth: '28rem', width: '100%', padding: '1.5rem' }}>
        <h3 className="font-bold text-white" style={{ fontSize: '1.125rem', marginBottom: '1rem' }}>Edit Group Name</h3>
        <input type="text" id="group-name-input" className="border border-gray-600 rounded-md bg-gray-700 text-white focus:outline-none focus:ring-2 focus:ring-blue-500" style={{ width: '100%', padding: '0.5rem 0.75rem', marginBottom: '1rem' }} placeholder="Enter group name (or leave empty for member list)" maxLength="100" value={name} onChange={e => setName(e.target.value)} onKeyPress={e => { if (e.key === 'Enter') handleSave(); }} autoFocus />
        <div className="flex" style={{ gap: '0.75rem' }}>
          <button id="save-name-btn" onClick={handleSave} className="bg-blue-500 hover:bg-blue-600 text-white rounded flex-1" style={{ padding: '0.5rem 1rem' }}>Save</button>
          <button id="cancel-name-btn" onClick={onClose} className="bg-gray-500 hover:bg-gray-600 text-white rounded flex-1" style={{ padding: '0.5rem 1rem' }}>Cancel</button>
        </div>
      </div>
    </div>
  );
}