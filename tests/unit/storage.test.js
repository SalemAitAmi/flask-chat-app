import { describe, it, expect, beforeEach } from 'vitest';
import {
  storeSignedPreKey, storeOneTimePreKey, storePreKeysLocally,
  getStoredPrivateKey, removeUsedOneTimeKey, clearUserPreKeys,
  hasStoredPreKeys, getStoredPassphrase, storePassphrase,
  clearStoredPassphrase, setCurrentUser, getCurrentUser,
  clearSessionData, clearAllStorage, _resetForTests, _deleteDatabase,
  debugStorageContents, getOneTimePreKeyCount, getStoredKeyIds
} from '@crypto/storage.js';
import { bytesToHex, hexToBytes } from '@crypto/utils.js';

const A = 'alice', B = 'bob';
const H32 = 'ab'.repeat(32), H32_ALT = 'cd'.repeat(32);

async function freshDB() {
  _resetForTests();
  sessionStorage.clear();
  await _deleteDatabase();
}

describe('Storage with Per-User Stores', () => {
  beforeEach(freshDB);

  describe('User context', () => {
    it('set and get', () => {
      setCurrentUser(A);
      expect(getCurrentUser()).toBe(A);
    });
    
    it('clear with null', () => {
      setCurrentUser(A);
      setCurrentUser(null);
      expect(getCurrentUser()).toBeNull();
    });
  });

  describe('Passphrase (per-user store)', () => {
    it('stores and retrieves per-user', async () => {
      setCurrentUser(A);
      await storePassphrase('secret', A);
      expect(await getStoredPassphrase(A)).toBe('secret');
    });

    it('isolates by user - different stores', async () => {
      setCurrentUser(A);
      await storePassphrase('alpha', A);
      await storePassphrase('bravo', B);
      expect(await getStoredPassphrase(A)).toBe('alpha');
      expect(await getStoredPassphrase(B)).toBe('bravo');
    });

    it('ignores null passphrase', async () => {
      setCurrentUser(A);
      await storePassphrase('x', A);
      await storePassphrase(null, A);
      expect(await getStoredPassphrase(A)).toBe('x');
    });

    it('clears passphrase', async () => {
      setCurrentUser(A);
      await storePassphrase('x', A);
      await clearStoredPassphrase(A);
      expect(await getStoredPassphrase(A)).toBeNull();
    });

    it('survives clearSessionData', async () => {
      setCurrentUser(A);
      await storePassphrase('persist', A);
      clearSessionData();
      expect(getCurrentUser()).toBeNull();
      // Can still retrieve with explicit username
      expect(await getStoredPassphrase(A)).toBe('persist');
    });
  });

  describe('Signed pre-keys (per-user store)', () => {
    it('store and retrieve', async () => {
      setCurrentUser(A);
      await storeSignedPreKey(1, H32, A);
      const key = await getStoredPrivateKey('signed', 1, hexToBytes, A);
      expect(bytesToHex(key)).toBe(H32);
    });

    it('null for missing key', async () => {
      setCurrentUser(A);
      await storeSignedPreKey(1, H32, A); // Ensure store exists
      expect(await getStoredPrivateKey('signed', 99, hexToBytes, A)).toBeNull();
    });

    it('null for null/undefined keyId', async () => {
      setCurrentUser(A);
      expect(await getStoredPrivateKey('signed', null, hexToBytes, A)).toBeNull();
      expect(await getStoredPrivateKey('signed', undefined, hexToBytes, A)).toBeNull();
    });

    it('completely isolates by user - different stores', async () => {
      // Store same keyId for both users
      await storeSignedPreKey(1, H32, A);
      await storeSignedPreKey(1, H32_ALT, B);
      
      // Each user gets their own value
      expect(bytesToHex(await getStoredPrivateKey('signed', 1, hexToBytes, A))).toBe(H32);
      expect(bytesToHex(await getStoredPrivateKey('signed', 1, hexToBytes, B))).toBe(H32_ALT);
    });

    it('throws without user context', async () => {
      setCurrentUser(null);
      await expect(storeSignedPreKey(1, H32)).rejects.toThrow('No user context');
    });
  });

  describe('One-time pre-keys (per-user store)', () => {
    it('store and retrieve', async () => {
      setCurrentUser(A);
      await storeOneTimePreKey(5, H32, A);
      const key = await getStoredPrivateKey('oneTime', 5, hexToBytes, A);
      expect(bytesToHex(key)).toBe(H32);
    });

    it('remove key', async () => {
      setCurrentUser(A);
      await storeOneTimePreKey(5, H32, A);
      await removeUsedOneTimeKey(5, A);
      expect(await getStoredPrivateKey('oneTime', 5, hexToBytes, A)).toBeNull();
    });

    it('remove non-existent is safe', async () => {
      setCurrentUser(A);
      await storeOneTimePreKey(1, H32, A); // Ensure store exists
      await expect(removeUsedOneTimeKey(999, A)).resolves.not.toThrow();
    });

    it('completely isolates by user', async () => {
      await storeOneTimePreKey(10, H32, A);
      await storeOneTimePreKey(10, H32_ALT, B);
      
      expect(bytesToHex(await getStoredPrivateKey('oneTime', 10, hexToBytes, A))).toBe(H32);
      expect(bytesToHex(await getStoredPrivateKey('oneTime', 10, hexToBytes, B))).toBe(H32_ALT);
    });
  });

  describe('storePreKeysLocally', () => {
    it('stores signed + OTKs', async () => {
      setCurrentUser(A);
      const spk = { keyId: 1, privateKey: new Uint8Array(32).fill(0xaa) };
      const otks = [
        { keyId: 10, privateKey: new Uint8Array(32).fill(0xbb) },
        { keyId: 11, privateKey: new Uint8Array(32).fill(0xcc) }
      ];
      await storePreKeysLocally(spk, otks, bytesToHex, A);
      
      expect((await getStoredPrivateKey('signed', 1, hexToBytes, A))[0]).toBe(0xaa);
      expect((await getStoredPrivateKey('oneTime', 10, hexToBytes, A))[0]).toBe(0xbb);
      expect((await getStoredPrivateKey('oneTime', 11, hexToBytes, A))[0]).toBe(0xcc);
    });

    it('appends new keys without affecting existing', async () => {
      setCurrentUser(A);
      
      // First batch
      await storePreKeysLocally(
        { keyId: 1, privateKey: new Uint8Array(32).fill(0xaa) },
        [
          { keyId: 10, privateKey: new Uint8Array(32).fill(0xbb) },
          { keyId: 11, privateKey: new Uint8Array(32).fill(0xcc) }
        ],
        bytesToHex, A
      );

      // Second batch - different key IDs
      await storePreKeysLocally(
        { keyId: 2, privateKey: new Uint8Array(32).fill(0xdd) },
        [
          { keyId: 12, privateKey: new Uint8Array(32).fill(0xee) },
          { keyId: 13, privateKey: new Uint8Array(32).fill(0xff) }
        ],
        bytesToHex, A
      );

      // All keys should exist
      expect((await getStoredPrivateKey('signed', 1, hexToBytes, A))[0]).toBe(0xaa);
      expect((await getStoredPrivateKey('signed', 2, hexToBytes, A))[0]).toBe(0xdd);
      expect((await getStoredPrivateKey('oneTime', 10, hexToBytes, A))[0]).toBe(0xbb);
      expect((await getStoredPrivateKey('oneTime', 11, hexToBytes, A))[0]).toBe(0xcc);
      expect((await getStoredPrivateKey('oneTime', 12, hexToBytes, A))[0]).toBe(0xee);
      expect((await getStoredPrivateKey('oneTime', 13, hexToBytes, A))[0]).toBe(0xff);
    });

    it('does not affect other users - complete isolation', async () => {
      // Store keys for user A
      await storePreKeysLocally(
        { keyId: 1, privateKey: new Uint8Array(32).fill(0xaa) },
        [{ keyId: 10, privateKey: new Uint8Array(32).fill(0xbb) }],
        bytesToHex, A
      );

      // Store keys for user B with SAME key IDs
      await storePreKeysLocally(
        { keyId: 1, privateKey: new Uint8Array(32).fill(0xcc) },
        [{ keyId: 10, privateKey: new Uint8Array(32).fill(0xdd) }],
        bytesToHex, B
      );

      // Both users' keys should be intact - stored in separate stores
      expect((await getStoredPrivateKey('signed', 1, hexToBytes, A))[0]).toBe(0xaa);
      expect((await getStoredPrivateKey('signed', 1, hexToBytes, B))[0]).toBe(0xcc);
      expect((await getStoredPrivateKey('oneTime', 10, hexToBytes, A))[0]).toBe(0xbb);
      expect((await getStoredPrivateKey('oneTime', 10, hexToBytes, B))[0]).toBe(0xdd);
    });

    it('accepts hex strings', async () => {
      setCurrentUser(A);
      await storePreKeysLocally({ keyId: 1, privateKey: H32 }, null, bytesToHex, A);
      expect(bytesToHex(await getStoredPrivateKey('signed', 1, hexToBytes, A))).toBe(H32);
    });

    it('null signed + null otks is safe', async () => {
      setCurrentUser(A);
      await expect(storePreKeysLocally(null, null, bytesToHex, A)).resolves.not.toThrow();
    });

    it('throws without user', async () => {
      setCurrentUser(null);
      await expect(storePreKeysLocally({ keyId: 1, privateKey: H32 }, null, bytesToHex))
        .rejects.toThrow('No user context');
    });
  });

  describe('Key counting and listing', () => {
    it('getOneTimePreKeyCount returns correct count', async () => {
      setCurrentUser(A);
      await storeOneTimePreKey(1, H32, A);
      expect(await getOneTimePreKeyCount(A)).toBe(1);

      await storeOneTimePreKey(2, H32, A);
      await storeOneTimePreKey(3, H32, A);
      expect(await getOneTimePreKeyCount(A)).toBe(3);
    });

    it('getStoredKeyIds returns key IDs', async () => {
      setCurrentUser(A);
      await storeSignedPreKey(1, H32, A);
      await storeSignedPreKey(5, H32, A);
      await storeOneTimePreKey(10, H32, A);
      await storeOneTimePreKey(20, H32, A);

      const signedIds = await getStoredKeyIds('signed', A);
      const otIds = await getStoredKeyIds('oneTime', A);

      expect(signedIds).toContain(1);
      expect(signedIds).toContain(5);
      expect(otIds).toContain(10);
      expect(otIds).toContain(20);
    });

    it('counts are isolated by user', async () => {
      await storeOneTimePreKey(1, H32, A);
      await storeOneTimePreKey(2, H32, A);
      await storeOneTimePreKey(1, H32, B);

      expect(await getOneTimePreKeyCount(A)).toBe(2);
      expect(await getOneTimePreKeyCount(B)).toBe(1);
    });
  });

  describe('hasStoredPreKeys', () => {
    it('false when no signed keys', async () => {
      setCurrentUser(A);
      // Force store creation
      await storePassphrase('x', A);
      expect(await hasStoredPreKeys(A)).toBe(false);
    });

    it('true after storing signed key', async () => {
      setCurrentUser(A);
      await storeSignedPreKey(1, H32, A);
      expect(await hasStoredPreKeys(A)).toBe(true);
    });

    it('scoped to user', async () => {
      await storeSignedPreKey(1, H32, A);
      // B has no keys
      await storePassphrase('x', B); // Just to create B's stores
      expect(await hasStoredPreKeys(B)).toBe(false);
    });
  });

  describe('Cleanup', () => {
    it('clearSessionData keeps pre-keys and passphrase', async () => {
      setCurrentUser(A);
      await storePassphrase('p', A);
      await storeSignedPreKey(1, H32, A);
      
      clearSessionData();
      
      expect(getCurrentUser()).toBeNull();
      expect(await getStoredPrivateKey('signed', 1, hexToBytes, A)).not.toBeNull();
      expect(await getStoredPassphrase(A)).toBe('p');
    });

    it('clearUserPreKeys clears only that user\'s keys', async () => {
      await storeSignedPreKey(1, H32, A);
      await storeOneTimePreKey(2, H32, A);
      await storeSignedPreKey(1, H32_ALT, B);

      await clearUserPreKeys(A);

      expect(await getStoredPrivateKey('signed', 1, hexToBytes, A)).toBeNull();
      expect(await getStoredPrivateKey('oneTime', 2, hexToBytes, A)).toBeNull();
      // B's keys are untouched
      expect(await getStoredPrivateKey('signed', 1, hexToBytes, B)).not.toBeNull();
    });

    it('clearAllStorage clears session + all user data', async () => {
      setCurrentUser(A);
      await storePassphrase('p', A);
      await storeSignedPreKey(1, H32, A);

      await clearAllStorage(A);

      expect(getCurrentUser()).toBeNull();
      expect(await getStoredPrivateKey('signed', 1, hexToBytes, A)).toBeNull();
      expect(await getStoredPassphrase(A)).toBeNull();
    });
  });

  describe('Edge cases', () => {
    it('string keyId coerced to number', async () => {
      setCurrentUser(A);
      await storeSignedPreKey('7', H32, A);
      expect(await getStoredPrivateKey('signed', 7, hexToBytes, A)).not.toBeNull();
    });

    it('updating same id replaces value', async () => {
      setCurrentUser(A);
      await storeSignedPreKey(1, H32, A);
      await storeSignedPreKey(1, H32_ALT, A);
      expect(bytesToHex(await getStoredPrivateKey('signed', 1, hexToBytes, A))).toBe(H32_ALT);
    });
  });

  describe('Debug utility', () => {
    it('debugStorageContents does not throw with user', async () => {
      setCurrentUser(A);
      await storeSignedPreKey(1, H32, A);
      await expect(debugStorageContents()).resolves.not.toThrow();
    });

    it('debugStorageContents works without user', async () => {
      setCurrentUser(null);
      await expect(debugStorageContents()).resolves.not.toThrow();
    });
  });
});