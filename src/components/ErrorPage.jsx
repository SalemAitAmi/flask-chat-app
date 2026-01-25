import React from 'react';

export default function ErrorPage({ message = 'An error occurred', navigate }) {
  return (
    <div className="mx-auto" style={{ maxWidth: '32rem', marginTop: '2.5rem', padding: '0 1rem' }}>
      <div className="bg-white rounded-lg shadow-xl overflow-hidden">
        <div className="bg-red-500 text-center" style={{ padding: '1.25rem 1.5rem' }}>
          <svg className="mx-auto text-white" style={{ height: '3rem', width: '3rem' }} fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z"></path></svg>
          <h3 className="text-white font-medium" style={{ marginTop: '0.75rem', fontSize: '1.125rem' }}>Error</h3>
        </div>
        <div className="text-center" style={{ padding: '1.25rem 1.5rem' }}>
          <p className="text-gray-700" style={{ fontSize: '1rem', marginBottom: '1.5rem' }}>{message}</p>
          <button onClick={() => navigate('/chat')} className="bg-blue-500 hover:bg-blue-600 text-white font-medium rounded-md transition duration-200" style={{ padding: '0.5rem 1rem' }}>Return to Conversations</button>
        </div>
      </div>
    </div>
  );
}