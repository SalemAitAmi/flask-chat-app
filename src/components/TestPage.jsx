import React, { useState, useRef } from 'react';

export default function TestPage() {
  const [consoleOutput, setConsoleOutput] = useState('🧪 Tests are now run via Vitest (npm test) and Playwright (npm run test:e2e)\n');

  return (
    <div className="mx-auto" style={{ maxWidth: '56rem' }}>
      <h1 className="font-bold" style={{ fontSize: '1.875rem', marginBottom: '1.5rem' }}>Test Suite</h1>
      <div className="bg-gray-800 rounded-lg" style={{ padding: '1.5rem', marginBottom: '1.5rem' }}>
        <h2 className="font-semibold" style={{ fontSize: '1.25rem', marginBottom: '1rem' }}>🧪 Running Tests</h2>
        <div className="text-gray-400" style={{ fontSize: '0.875rem' }}>
          <p style={{ marginBottom: '0.5rem' }}>• <strong>Unit tests:</strong> <code>npm test</code> (Vitest — crypto, utilities, components)</p>
          <p style={{ marginBottom: '0.5rem' }}>• <strong>E2E tests:</strong> <code>npm run test:e2e</code> (Playwright — auth, chat flows)</p>
          <p>• <strong>All tests:</strong> <code>npm run test:all</code></p>
        </div>
      </div>
      <div className="bg-gray-900 rounded-lg" style={{ padding: '1rem', marginTop: '1.5rem' }}>
        <h3 className="font-semibold" style={{ fontSize: '1.125rem', marginBottom: '1rem' }}>📋 Info</h3>
        <pre className="text-gray-300" style={{ fontSize: '0.875rem', whiteSpace: 'pre-wrap', height: '10rem', overflowY: 'auto' }}>{consoleOutput}</pre>
      </div>
    </div>
  );
}