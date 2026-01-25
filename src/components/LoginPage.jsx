import React, { useState } from 'react';
import { useAuth } from '@context/AuthContext.jsx';
import { syncTimezoneWithBackend } from '@utils/helpers.js';

export default function LoginPage({ navigate }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const { login } = useAuth();

  const handleSubmit = async (e) => {
    e.preventDefault();
    const result = await login(username, password);
    if (result.success) {
      await syncTimezoneWithBackend();
      navigate('/chat');
    } else {
      alert(result.message || 'Login failed');
    }
  };

  return (
    <div className="mx-auto bg-gray-800 rounded-lg" style={{ maxWidth: '28rem', padding: '1.5rem' }}>
      <h1 className="font-bold" style={{ fontSize: '1.5rem', marginBottom: '1rem' }}>Login</h1>
      <form id="login-form" onSubmit={handleSubmit} style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
        <input type="text" id="username" placeholder="Username" className="bg-gray-700 rounded" style={{ width: '100%', padding: '0.5rem' }} value={username} onChange={e => setUsername(e.target.value)} />
        <input type="password" id="password" placeholder="Password" className="bg-gray-700 rounded" style={{ width: '100%', padding: '0.5rem' }} value={password} onChange={e => setPassword(e.target.value)} />
        <button type="submit" className="bg-blue-600 rounded" style={{ width: '100%', padding: '0.5rem' }}>Login</button>
      </form>
      <p><a href="/register" onClick={e => { e.preventDefault(); navigate('/register'); }} className="text-blue-400">Register</a></p>
    </div>
  );
}