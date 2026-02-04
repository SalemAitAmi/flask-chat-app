import { describe, it, expect, beforeEach } from 'vitest';
import {
  storeSignedPreKey, storeOneTimePreKey, storePreKeysLocally,
  getStoredPrivateKey, removeUsedOneTimeKey, clearUserPreKeys,
  hasStoredPreKeys, getStoredPassphrase, storePassphrase,
  clearStoredPassphrase, setCurrentUser, getCurrentUser,
  clearSessionData, clearAllStorage, _resetForTests
} from '@crypto/storage.js';
import { bytesToHex, hexToBytes } from '@crypto/utils.js';

const A = 'alice', B = 'bob';
const H32 = 'ab'.repeat(32), H32_ALT = 'cd'.repeat(32);

async function freshDB() {
  _resetForTests();
  sessionStorage.clear();
  await new Promise((ok, fail) => {
    const r = indexedDB.deleteDatabase('e2e-crypto-store');
    r.onsuccess = ok; r.onerror = fail;
  });
}

describe('Storage', () => {
  beforeEach(freshDB);

  describe('User context', () => {
    it('set and get', () => { setCurrentUser(A); expect(getCurrentUser()).toBe(A); });
    it('clear with null', () => { setCurrentUser(A); setCurrentUser(null); expect(getCurrentUser()).toBeNull(); });
  });

  describe('Passphrase (IndexedDB)', () => {
    it('stores and retrieves per-user', async () => {
      setCurrentUser(A);
      await storePassphrase('secret', A);
      expect(await getStoredPassphrase(A)).toBe('secret');
    });

    it('isolates by user', async () => {
      setCurrentUser(A);
      await storePassphrase('alpha', A);
      await storePassphrase('bravo', B);
      expect(await getStoredPassphrase(A)).toBe('alpha');
      expect(await getStoredPassphrase(B)).toBe('bravo');
    });

    it('ignores null', async () => {
      setCurrentUser(A);
      await storePassphrase('x', A);
      await storePassphrase(null, A);
      expect(await getStoredPassphrase(A)).toBe('x');
    });

    it('clears', async () => {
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
      expect(await getStoredPassphrase(A)).toBe('persist');
    });
  });

  describe('Signed pre-keys', () => {
    it('store and retrieve', async () => {
      setCurrentUser(A);
      await storeSignedPreKey(1, H32, A);
      const k = await getStoredPrivateKey('signed', 1, hexToBytes, A);
      expect(bytesToHex(k)).toBe(H32);
    });

    it('null for missing', async () => {
      setCurrentUser(A);
      expect(await getStoredPrivateKey('signed', 99, hexToBytes, A)).toBeNull();
    });

    it('null for null/undefined keyId', async () => {
      setCurrentUser(A);
      expect(await getStoredPrivateKey('signed', null, hexToBytes, A)).toBeNull();
      expect(await getStoredPrivateKey('signed', undefined, hexToBytes, A)).toBeNull();
    });

    it('isolates by user', async () => {
      await storeSignedPreKey(1, H32, A);
      await storeSignedPreKey(1, H32_ALT, B);
      expect(bytesToHex(await getStoredPrivateKey('signed', 1, hexToBytes, A))).toBe(H32);
      expect(bytesToHex(await getStoredPrivateKey('signed', 1, hexToBytes, B))).toBe(H32_ALT);
    });

    it('throws without user', async () => {
      setCurrentUser(null);
      await expect(storeSignedPreKey(1, H32)).rejects.toThrow('No user context');
    });
  });

  describe('One-time pre-keys', () => {
    it('store and retrieve', async () => {
      setCurrentUser(A);
      await storeOneTimePreKey(5, H32, A);
      expect(bytesToHex(await getStoredPrivateKey('oneTime', 5, hexToBytes, A))).toBe(H32);
    });

    it('remove', async () => {
      setCurrentUser(A);
      await storeOneTimePreKey(5, H32, A);
      await removeUsedOneTimeKey(5, A);
      expect(await getStoredPrivateKey('oneTime', 5, hexToBytes, A)).toBeNull();
    });

    it('remove non-existent is safe', async () => {
      setCurrentUser(A);
      await expect(removeUsedOneTimeKey(999, A)).resolves.not.toThrow();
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

  describe('hasStoredPreKeys', () => {
    it('false when empty', async () => {
      setCurrentUser(A);
      expect(await hasStoredPreKeys(A)).toBe(false);
    });

    it('true after store', async () => {
      setCurrentUser(A);
      await storeSignedPreKey(1, H32, A);
      expect(await hasStoredPreKeys(A)).toBe(true);
    });

    it('scoped to user', async () => {
      await storeSignedPreKey(1, H32, A);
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

    it('clearUserPreKeys removes only that user', async () => {
      await storeSignedPreKey(1, H32, A);
      await storeOneTimePreKey(2, H32, A);
      await storeSignedPreKey(1, H32_ALT, B);

      await clearUserPreKeys(A);

      expect(await getStoredPrivateKey('signed', 1, hexToBytes, A)).toBeNull();
      expect(await getStoredPrivateKey('oneTime', 2, hexToBytes, A)).toBeNull();
      expect(await getStoredPrivateKey('signed', 1, hexToBytes, B)).not.toBeNull();
    });

    it('clearAllStorage clears session + keys + passphrase', async () => {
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

    it('overwrites same id', async () => {
      setCurrentUser(A);
      await storeSignedPreKey(1, H32, A);
      await storeSignedPreKey(1, H32_ALT, A);
      expect(bytesToHex(await getStoredPrivateKey('signed', 1, hexToBytes, A))).toBe(H32_ALT);
    });
  });
});