import React from 'react';

export default function Layout({ children }) {
  return (
    <>
      <nav className="bg-gray-800 flex justify-between items-center" style={{ padding: '1rem' }}>
        <span className="font-bold" style={{ fontSize: '1.125rem' }}>Secure Chat App (E2E)</span>
      </nav>
      <main className="flex-grow" style={{ padding: '1rem' }}>
        {children}
      </main>
    </>
  );
}