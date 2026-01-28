import { vi, beforeEach } from 'vitest';

// Create a persistent storage object for localStorage mock
let storage = {};

// Mock localStorage with actual storage behavior
const localStorageMock = {
  getItem: vi.fn((key) => storage[key] ?? null),
  setItem: vi.fn((key, value) => { storage[key] = String(value); }),
  removeItem: vi.fn((key) => { delete storage[key]; }),
  clear: vi.fn(() => { storage = {}; })
};

Object.defineProperty(global, 'localStorage', { value: localStorageMock, writable: true });

// Reset storage before each test (but not the mock functions)
beforeEach(() => {
  storage = {};
});

// Mock crypto.getRandomValues
Object.defineProperty(global, 'crypto', {
  value: {
    getRandomValues: (arr) => {
      for (let i = 0; i < arr.length; i++) {
        arr[i] = Math.floor(Math.random() * 256);
      }
      return arr;
    }
  }
});

// Mock TextEncoder/TextDecoder
global.TextEncoder = TextEncoder;
global.TextDecoder = TextDecoder;

// Mock btoa/atob
global.btoa = (str) => Buffer.from(str, 'binary').toString('base64');
global.atob = (str) => Buffer.from(str, 'base64').toString('binary');

// Mock fetch
global.fetch = vi.fn();

// Mock performance
if (!global.performance) {
  global.performance = { now: () => Date.now() };
}
