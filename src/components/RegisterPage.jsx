import React, { useState } from 'react';
import { useAuth } from '@context/AuthContext.jsx';
import * as cryptoUtils from '@crypto/utils.js';
import * as storage from '@crypto/storage.js';
import { storePendingPreKeyGeneration } from '@services/auth.js';
import { syncTimezoneWithBackend } from '@utils/helpers.js';

export default function RegisterPage({ navigate }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [e2ePassphrase, setE2ePassphrase] = useState('');
  const [error, setError] = useState('');
  const [isSubmitting, setIsSubmitting] = useState(false);
  const { register, login } = useAuth();

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    if (password !== confirmPassword) { setError('Passwords do not match'); return; }
    if (e2ePassphrase.length < 8) { setError('E2E passphrase must be at least 8 characters long'); return; }

    setIsSubmitting(true);
    try {
      const salt = cryptoUtils.generateSalt();
      const keyPair = cryptoUtils.deriveKeyPairFromPassphrase(e2ePassphrase, salt);
      const initialBundle = {
        identity_key: cryptoUtils.bytesToHex(keyPair.publicKey),
        signed_pre_key: null,
        one_time_pre_keys: []
      };

      // Persist passphrase in IndexedDB before anything else
      storage.setCurrentUser(username);
      await storage.storePassphrase(e2ePassphrase, username);

      const data = await register(username, password, initialBundle, cryptoUtils.arrayBufferToBase64(salt));
      if (data.status === 'OK') {
        storePendingPreKeyGeneration(username, e2ePassphrase, keyPair.privateKey);
        const loginResult = await login(username, password);
        if (loginResult.success) {
          await syncTimezoneWithBackend();
          navigate('/chat');
        } else {
          navigate('/login');
        }
      } else {
        setError(data.message || 'Registration failed');
      }
    } catch (err) {
      setError('Error during registration: ' + err.message);
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <div className="mx-auto" style={{ maxWidth: '28rem', marginTop: '2.5rem', padding: '0 1rem' }}>
      <div className="bg-gray-800 rounded-lg shadow-xl overflow-hidden">
        <div style={{ padding: '1.25rem 1.5rem' }}>
          <div className="text-center" style={{ marginBottom: '1.5rem' }}>
            <h2 className="font-bold text-white" style={{ fontSize: '1.5rem' }}>Create an Account</h2>
            <p className="text-gray-400" style={{ marginTop: '0.5rem', fontSize: '0.875rem' }}>Join the conversation today</p>
          </div>
          {error && <div id="error-message" className="bg-red-100 border border-red-400 text-red-700 rounded" style={{ padding: '0.75rem 1rem', marginBottom: '1rem' }}>{error}</div>}
          <form id="register-form" onSubmit={handleSubmit}>
            <div style={{ marginBottom: '1rem' }}>
              <label htmlFor="username" className="block text-gray-300 font-medium" style={{ fontSize: '0.875rem', marginBottom: '0.25rem' }}>Username</label>
              <input type="text" id="username" className="border border-gray-600 rounded-md bg-gray-700 text-white focus:outline-none focus:ring-2 focus:ring-blue-500" style={{ width: '100%', padding: '0.5rem 0.75rem' }} placeholder="Choose a username" minLength="3" required value={username} onChange={e => setUsername(e.target.value)} />
            </div>
            <div style={{ marginBottom: '1rem' }}>
              <label htmlFor="password" className="block text-gray-300 font-medium" style={{ fontSize: '0.875rem', marginBottom: '0.25rem' }}>Password</label>
              <input type="password" id="password" className="border border-gray-600 rounded-md bg-gray-700 text-white focus:outline-none focus:ring-2 focus:ring-blue-500" style={{ width: '100%', padding: '0.5rem 0.75rem' }} placeholder="Enter password" minLength="6" required value={password} onChange={e => setPassword(e.target.value)} />
            </div>
            <div style={{ marginBottom: '1rem' }}>
              <label htmlFor="confirm-password" className="block text-gray-300 font-medium" style={{ fontSize: '0.875rem', marginBottom: '0.25rem' }}>Confirm Password</label>
              <input type="password" id="confirm-password" className="border border-gray-600 rounded-md bg-gray-700 text-white focus:outline-none focus:ring-2 focus:ring-blue-500" style={{ width: '100%', padding: '0.5rem 0.75rem' }} placeholder="Re-enter password" minLength="6" required value={confirmPassword} onChange={e => setConfirmPassword(e.target.value)} />
            </div>
            <div style={{ marginBottom: '1.5rem' }}>
              <label htmlFor="e2e-passphrase" className="block text-gray-300 font-medium" style={{ fontSize: '0.875rem', marginBottom: '0.25rem' }}>
                E2E Encryption Passphrase <span className="text-gray-400" style={{ fontSize: '0.75rem' }}>(for message encryption)</span>
              </label>
              <input type="password" id="e2e-passphrase" className="border border-gray-600 rounded-md bg-gray-700 text-white focus:outline-none focus:ring-2 focus:ring-blue-500" style={{ width: '100%', padding: '0.5rem 0.75rem' }} placeholder="Enter encryption passphrase" minLength="8" required value={e2ePassphrase} onChange={e => setE2ePassphrase(e.target.value)} />
              <p className="text-gray-400" style={{ marginTop: '0.25rem', fontSize: '0.75rem' }}>⚠️ Store this passphrase safely. It cannot be recovered if lost.</p>
            </div>
            <button type="submit" className="bg-blue-500 hover:bg-blue-600 text-white font-medium rounded-md transition duration-200" style={{ width: '100%', padding: '0.5rem 1rem' }} disabled={isSubmitting}>
              {isSubmitting ? 'Creating account...' : 'Register'}
            </button>
          </form>
          <div className="text-center" style={{ marginTop: '1.5rem' }}>
            <p className="text-gray-400" style={{ fontSize: '0.875rem' }}>
              Already have an account?{' '}
              <a href="/login" onClick={e => { e.preventDefault(); navigate('/login'); }} className="text-blue-400 hover:text-blue-300">Log in</a>
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}