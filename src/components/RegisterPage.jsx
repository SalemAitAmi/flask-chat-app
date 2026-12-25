import React, { useState } from 'react';
import { useAuth } from '@context/AuthContext.jsx';
import { cryptoManager, buildRegistrationMaterial, MIN_PASSPHRASE_LENGTH } from '@crypto/index.js';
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
    if (e2ePassphrase.length < MIN_PASSPHRASE_LENGTH) { setError(`E2E passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters long`); return; }
    if (e2ePassphrase === password) { setError('The E2E passphrase must differ from the login password'); return; }
    setIsSubmitting(true);
    try {
      const { identity, payload } = buildRegistrationMaterial(e2ePassphrase);
      const data = await register({ username, password, ...payload });
      if (data.status !== 'OK') { setError(data.message || 'Registration failed'); return; }
      await cryptoManager.adoptIdentity(username, identity, { password });
      const loginResult = await login(username, password);
      if (loginResult.success) { await syncTimezoneWithBackend(); navigate('/chat'); }
      else navigate('/login');
    } catch (err) {
      setError('Error during registration: ' + err.message);
    } finally {
      setIsSubmitting(false);
    }
  };

  const field = (id, label, type, value, setter, placeholder, minLength, autoComplete) => (
    <div style={{ marginBottom: '1rem' }}>
      <label htmlFor={id} className="block text-gray-300 font-medium" style={{ fontSize: '0.875rem', marginBottom: '0.25rem' }}>{label}</label>
      <input type={type} id={id} autoComplete={autoComplete} className="border border-gray-600 rounded-md bg-gray-700 text-white focus:outline-none focus:ring-2 focus:ring-blue-500" style={{ width: '100%', padding: '0.5rem 0.75rem' }} placeholder={placeholder} minLength={minLength} required value={value} onChange={e => setter(e.target.value)} />
    </div>
  );

  return (
    <div className="mx-auto" style={{ maxWidth: '28rem', marginTop: '2.5rem', padding: '0 1rem' }}>
      <div className="bg-gray-800 rounded-lg shadow-xl overflow-hidden">
        <div style={{ padding: '1.25rem 1.5rem' }}>
          <div className="text-center" style={{ marginBottom: '1.5rem' }}>
            <h2 className="font-bold text-white" style={{ fontSize: '1.5rem' }}>Create an Account</h2>
          </div>
          {error && <div id="error-message" className="bg-red-100 border border-red-400 text-red-700 rounded" style={{ padding: '0.75rem 1rem', marginBottom: '1rem' }}>{error}</div>}
          <form id="register-form" onSubmit={handleSubmit}>
            {field('username', 'Username', 'text', username, setUsername, 'Choose a username', 3, 'username')}
            {field('password', 'Password', 'password', password, setPassword, 'Enter password', 6, 'new-password')}
            {field('confirm-password', 'Confirm Password', 'password', confirmPassword, setConfirmPassword, 'Re-enter password', 6, 'new-password')}
            {field('e2e-passphrase', 'E2E Encryption Passphrase', 'password', e2ePassphrase, setE2ePassphrase, 'Enter encryption passphrase', MIN_PASSPHRASE_LENGTH, 'off')}
            <p className="text-gray-400" style={{ marginTop: '-0.5rem', marginBottom: '1.5rem', fontSize: '0.75rem' }}>⚠️ The passphrase never leaves this device and cannot be recovered if lost. Do not let the browser save it.</p>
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