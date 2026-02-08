import 'fake-indexeddb/auto';
import { vi, beforeEach, afterEach } from 'vitest';

// Storage mocks
let localStore = {};
let sessionStore = {};

function makeStorageMock(store) {
  return {
    getItem: vi.fn((key) => store[key] ?? null),
    setItem: vi.fn((key, value) => { store[key] = String(value); }),
    removeItem: vi.fn((key) => { delete store[key]; }),
    clear: vi.fn(() => { Object.keys(store).forEach(k => delete store[k]); }),
    get length() { return Object.keys(store).length; },
    key: vi.fn((i) => Object.keys(store)[i] ?? null)
  };
}

Object.defineProperty(global, 'localStorage', { value: makeStorageMock(localStore), writable: true });
Object.defineProperty(global, 'sessionStorage', { value: makeStorageMock(sessionStore), writable: true });

beforeEach(() => {
  // Clear storage mocks before each test
  Object.keys(localStore).forEach(k => delete localStore[k]);
  Object.keys(sessionStore).forEach(k => delete sessionStore[k]);
});

// Crypto polyfill
Object.defineProperty(global, 'crypto', {
  value: {
    getRandomValues: (arr) => {
      for (let i = 0; i < arr.length; i++) arr[i] = Math.floor(Math.random() * 256);
      return arr;
    }
  }
});

// Text encoder/decoder
global.TextEncoder = TextEncoder;
global.TextDecoder = TextDecoder;

// Base64
global.btoa = (str) => Buffer.from(str, 'binary').toString('base64');
global.atob = (str) => Buffer.from(str, 'base64').toString('binary');

// Fetch mock
global.fetch = vi.fn();

// Performance
if (!global.performance) global.performance = { now: () => Date.now() };