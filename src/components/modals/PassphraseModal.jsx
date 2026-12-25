import React, { useState, useRef, useEffect } from 'react';

export default function PassphraseModal({ onSubmit, onCancel, retry = false }) {
  const [value, setValue] = useState('');
  const inputRef = useRef(null);
  useEffect(() => { inputRef.current?.focus(); }, []);
  const handleOk = () => onSubmit(value.trim() || null);
  const handleKeyPress = (e) => { if (e.key === 'Enter') handleOk(); if (e.key === 'Escape') onCancel(); };
  return (
    <div id="passphrase-modal" className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50">
      <div className="bg-gray-800 rounded-lg mx-4" style={{ maxWidth: '28rem', width: '100%', padding: '1.5rem' }}>
        <h3 className="font-bold text-white" style={{ fontSize: '1.125rem', marginBottom: '1rem' }}>E2E Encryption</h3>
        <p className="text-gray-300" style={{ marginBottom: '1rem' }}>
          {retry ? 'That passphrase did not match your account. Please try again:' : 'Please enter your E2E encryption passphrase:'}
        </p>
        <input ref={inputRef} type="password" id="passphrase-input" autoComplete="off" className="border border-gray-600 rounded-md bg-gray-700 text-white focus:outline-none focus:ring-2 focus:ring-blue-500" style={{ width: '100%', padding: '0.5rem 0.75rem' }} placeholder="Enter passphrase" value={value} onChange={e => setValue(e.target.value)} onKeyPress={handleKeyPress} />
        <div className="flex" style={{ marginTop: '1rem', gap: '0.75rem' }}>
          <button id="passphrase-ok" onClick={handleOk} className="bg-blue-500 hover:bg-blue-600 text-white rounded" style={{ padding: '0.5rem 1rem' }}>OK</button>
          <button id="passphrase-cancel" onClick={onCancel} className="bg-gray-500 hover:bg-gray-600 text-white rounded" style={{ padding: '0.5rem 1rem' }}>Cancel</button>
        </div>
      </div>
    </div>
  );
}