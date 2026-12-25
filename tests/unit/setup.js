import 'fake-indexeddb/auto';
import { webcrypto } from 'node:crypto';
import { vi, beforeEach } from 'vitest';

// Real randomness for noble's randomBytes under jsdom.
if (!globalThis.crypto?.getRandomValues) {
  Object.defineProperty(globalThis, 'crypto', { value: webcrypto, configurable: true });
}

// Storage mocks (sessionStorage is used for the session user marker).
function makeStorageMock() {
  let store = {};
  return {
    getItem: vi.fn((k) => store[k] ?? null),
    setItem: vi.fn((k, v) => { store[k] = String(v); }),
    removeItem: vi.fn((k) => { delete store[k]; }),
    clear: vi.fn(() => { store = {}; }),
    get length() { return Object.keys(store).length; },
    key: vi.fn((i) => Object.keys(store)[i] ?? null)
  };
}
Object.defineProperty(globalThis, 'localStorage', { value: makeStorageMock(), writable: true });
Object.defineProperty(globalThis, 'sessionStorage', { value: makeStorageMock(), writable: true });

beforeEach(() => { localStorage.clear(); sessionStorage.clear(); });

globalThis.TextEncoder = TextEncoder;
globalThis.TextDecoder = TextDecoder;
if (!globalThis.btoa) globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
if (!globalThis.atob) globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');