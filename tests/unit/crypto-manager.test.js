import { describe, it, expect, vi, beforeEach } from 'vitest';
import { createCryptoManager } from '@crypto/crypto-manager.js';
import * as cryptoUtils from '@crypto/utils.js';

describe('CryptoManager', () => {
  let manager;

  beforeEach(() => {
    manager = createCryptoManager();
    vi.resetAllMocks();
  });

  it('should start uninitialized', () => {
    expect(manager.isInitialized()).toBe(false);
  });

  it('should return false for null username', async () => {
    const result = await manager.initialize(null, () => Promise.resolve('pass'));
    expect(result).toBe(false);
  });

  it('should report no conversation for unknown chatId', () => {
    expect(manager.hasConversation(999)).toBe(false);
  });

  it('should throw on encrypt without initialized conversation', async () => {
    await expect(manager.encryptMessage(1, 'test', 0)).rejects.toThrow();
  });

  it('should throw on decrypt without initialized conversation', () => {
    expect(() => manager.decryptMessage(1, {})).toThrow();
  });

  it('should return false for isGroupChat on unknown chat', () => {
    expect(manager.isGroupChat(999)).toBe(false);
  });
});