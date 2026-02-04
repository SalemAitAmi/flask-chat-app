import { describe, it, expect, vi, beforeEach } from 'vitest';
import { createCryptoManager } from '@crypto/crypto-manager.js';
import * as storage from '@crypto/storage.js';

async function freshDB() {
  storage._resetForTests();
  sessionStorage.clear();
  await new Promise((ok, fail) => {
    const r = indexedDB.deleteDatabase('e2e-crypto-store');
    r.onsuccess = ok;
    r.onerror = fail;
  });
}

describe('CryptoManager', () => {
  let manager;

  beforeEach(async () => {
    await freshDB();
    manager = createCryptoManager();
    vi.resetAllMocks();
  });

  describe('Initialization', () => {
    it('should start uninitialized', () => {
      expect(manager.isInitialized()).toBe(false);
    });

    it('should return false for null username', async () => {
      const result = await manager.initialize(null, () => Promise.resolve('pass'));
      expect(result).toBe(false);
    });

    it('should return false for empty username', async () => {
      const result = await manager.initialize('', () => Promise.resolve('pass'));
      expect(result).toBe(false);
    });
  });

  describe('Conversation Management', () => {
    it('should report no conversation for unknown chatId', () => {
      expect(manager.hasConversation(999)).toBe(false);
    });

    it('should return undefined for unknown conversation', () => {
      expect(manager.getConversation(999)).toBeUndefined();
    });

    it('should return empty map when no conversations', () => {
      expect(manager.getAllConversations().size).toBe(0);
    });
  });

  describe('Encryption/Decryption', () => {
    it('should throw on encrypt without initialized conversation', async () => {
      await expect(manager.encryptMessage(1, 'test', 0)).rejects.toThrow('not initialized');
    });

    it('should throw on decrypt without initialized conversation', () => {
      expect(() => manager.decryptMessage(1, {})).toThrow('not initialized');
    });

    it('should return errors for batch decrypt without initialized conversation', async () => {
      const results = await manager.decryptMessageBatch(1, [{ message: '{}' }]);
      expect(results[0].error).toBe('Not initialized');
      expect(results[0].plaintext).toBeNull();
    });
  });

  describe('Chat Type Detection', () => {
    it('should return false for isGroupChat on unknown chat', () => {
      expect(manager.isGroupChat(999)).toBe(false);
    });

    it('should handle string chatId', () => {
      expect(manager.isGroupChat('999')).toBe(false);
    });
  });

  describe('Accessors', () => {
    it('should return null keyPair when not initialized', () => {
      expect(manager.getKeyPair()).toBeNull();
    });

    it('should return null username when not initialized', () => {
      expect(manager.getUsername()).toBeNull();
    });

    it('should return DirectChatCrypto instance', () => {
      expect(manager.getDirectCrypto()).toBeDefined();
      expect(typeof manager.getDirectCrypto().encryptMessage).toBe('function');
    });

    it('should return GroupChatCrypto instance', () => {
      expect(manager.getGroupCrypto()).toBeDefined();
      expect(typeof manager.getGroupCrypto().encryptMessage).toBe('function');
    });
  });

  describe('Cleanup', () => {
    it('should handle cleanup when not initialized', async () => {
      await expect(manager.cleanup()).resolves.not.toThrow();
      expect(manager.isInitialized()).toBe(false);
    });
  });

  describe('Conversation Initialization', () => {
    it('should return false when manager not initialized', async () => {
      const result = await manager.initializeConversation(123);
      expect(result).toBe(false);
    });
  });
});