import { describe, it, expect, beforeEach } from 'vitest';
import * as cryptoUtils from '@crypto/utils.js';
import * as storage from '@crypto/storage.js';
import * as ed25519 from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha512';

ed25519.etc.sha512Sync = (...m) => sha512(ed25519.etc.concatBytes(...m));

const TEST_USER = 'prekey-test-user';

async function freshDB() {
  storage._resetForTests();
  sessionStorage.clear();
  await new Promise((ok, fail) => {
    const r = indexedDB.deleteDatabase('e2e-crypto-store');
    r.onsuccess = ok;
    r.onerror = fail;
  });
  storage.setCurrentUser(TEST_USER);
}

describe('Pre-Key Generation', () => {
  it('should generate signed pre-key with all required fields', () => {
    const salt = cryptoUtils.generateSalt();
    const kp = cryptoUtils.deriveKeyPairFromPassphrase('test', salt);
    const signed = cryptoUtils.generateSignedPreKey('test', kp.privateKey, 1);
    expect(signed.keyId).toBe(1);
    expect(signed.publicKey).toBeInstanceOf(Uint8Array);
    expect(signed.privateKey).toBeInstanceOf(Uint8Array);
    expect(signed.signature).toBeInstanceOf(Uint8Array);
    expect(signed.timestamp).toBeGreaterThan(0);
  });

  it('should generate 32-byte keys', () => {
    const salt = cryptoUtils.generateSalt();
    const kp = cryptoUtils.deriveKeyPairFromPassphrase('test', salt);
    const signed = cryptoUtils.generateSignedPreKey('test', kp.privateKey, 1);
    expect(signed.publicKey.length).toBe(32);
    expect(signed.privateKey.length).toBe(32);
  });

  it('should generate correct number of one-time pre-keys', () => {
    const keys = cryptoUtils.generateOneTimePreKeys('test', 1, 10);
    expect(keys.length).toBe(10);
  });

  it('should generate sequential key IDs', () => {
    const keys = cryptoUtils.generateOneTimePreKeys('test', 5, 3);
    expect(keys.map(k => k.keyId)).toEqual([5, 6, 7]);
  });

  it('should generate unique keys', () => {
    const keys = cryptoUtils.generateOneTimePreKeys('test', 1, 10);
    const pubs = new Set(keys.map(k => cryptoUtils.bytesToHex(k.publicKey)));
    expect(pubs.size).toBe(10);
  });

  it('should be non-deterministic (includes entropy)', () => {
    const salt = cryptoUtils.generateSalt();
    const kp = cryptoUtils.deriveKeyPairFromPassphrase('t', salt);
    const s1 = cryptoUtils.generateSignedPreKey('t', kp.privateKey, 1);
    const s2 = cryptoUtils.generateSignedPreKey('t', kp.privateKey, 1);
    expect(cryptoUtils.bytesToHex(s1.publicKey)).not.toBe(cryptoUtils.bytesToHex(s2.publicKey));
  });

  it('should include timestamp in one-time keys', () => {
    const keys = cryptoUtils.generateOneTimePreKeys('test', 1, 3);
    const now = Date.now();
    for (const k of keys) {
      expect(k.timestamp).toBeGreaterThan(now - 5000);
      expect(k.timestamp).toBeLessThanOrEqual(now + 1000);
    }
  });
});

describe('Signed Pre-Key Verification', () => {
  it('should verify valid signature', () => {
    const sigPriv = ed25519.utils.randomPrivateKey();
    const sigPub = ed25519.getPublicKey(sigPriv);
    const signed = cryptoUtils.generateSignedPreKey('test', sigPriv, 1);
    const bundle = {
      key_id: signed.keyId,
      public_key: cryptoUtils.bytesToHex(signed.publicKey),
      signature: cryptoUtils.bytesToHex(signed.signature),
      timestamp: signed.timestamp
    };
    expect(cryptoUtils.verifySignedPreKey(bundle, sigPub)).toBe(true);
  });

  it('should reject tampered public key', () => {
    const sigPriv = ed25519.utils.randomPrivateKey();
    const sigPub = ed25519.getPublicKey(sigPriv);
    const signed = cryptoUtils.generateSignedPreKey('test', sigPriv, 1);
    const tamperedKey = cryptoUtils.generateSalt(); // random 32 bytes
    const bundle = {
      key_id: signed.keyId,
      public_key: cryptoUtils.bytesToHex(tamperedKey),
      signature: cryptoUtils.bytesToHex(signed.signature),
      timestamp: signed.timestamp
    };
    expect(cryptoUtils.verifySignedPreKey(bundle, sigPub)).toBe(false);
  });

  it('should reject tampered timestamp', () => {
    const sigPriv = ed25519.utils.randomPrivateKey();
    const sigPub = ed25519.getPublicKey(sigPriv);
    const signed = cryptoUtils.generateSignedPreKey('test', sigPriv, 1);
    const bundle = {
      key_id: signed.keyId,
      public_key: cryptoUtils.bytesToHex(signed.publicKey),
      signature: cryptoUtils.bytesToHex(signed.signature),
      timestamp: signed.timestamp + 1000 // tampered
    };
    expect(cryptoUtils.verifySignedPreKey(bundle, sigPub)).toBe(false);
  });

  it('should reject wrong signer', () => {
    const sigPriv = ed25519.utils.randomPrivateKey();
    const wrongPub = ed25519.getPublicKey(ed25519.utils.randomPrivateKey());
    const signed = cryptoUtils.generateSignedPreKey('test', sigPriv, 1);
    const bundle = {
      key_id: signed.keyId,
      public_key: cryptoUtils.bytesToHex(signed.publicKey),
      signature: cryptoUtils.bytesToHex(signed.signature),
      timestamp: signed.timestamp
    };
    expect(cryptoUtils.verifySignedPreKey(bundle, wrongPub)).toBe(false);
  });

  it('should reject tampered key_id', () => {
    const sigPriv = ed25519.utils.randomPrivateKey();
    const sigPub = ed25519.getPublicKey(sigPriv);
    const signed = cryptoUtils.generateSignedPreKey('test', sigPriv, 1);
    const bundle = {
      key_id: 999, // tampered
      public_key: cryptoUtils.bytesToHex(signed.publicKey),
      signature: cryptoUtils.bytesToHex(signed.signature),
      timestamp: signed.timestamp
    };
    expect(cryptoUtils.verifySignedPreKey(bundle, sigPub)).toBe(false);
  });
});

describe('Pre-Key Storage (IndexedDB)', () => {
  beforeEach(freshDB);

  it('should store and retrieve signed key', async () => {
    const salt = cryptoUtils.generateSalt();
    const kp = cryptoUtils.deriveKeyPairFromPassphrase('s', salt);
    const signed = cryptoUtils.generateSignedPreKey('s', kp.privateKey, 42);

    await storage.storePreKeysLocally(signed, null, cryptoUtils.bytesToHex, TEST_USER);
    const retrieved = await storage.getStoredPrivateKey('signed', 42, cryptoUtils.hexToBytes, TEST_USER);

    expect(cryptoUtils.bytesToHex(retrieved)).toBe(cryptoUtils.bytesToHex(signed.privateKey));
  });

  it('should store and retrieve one-time keys', async () => {
    const keys = cryptoUtils.generateOneTimePreKeys('s', 100, 5);

    await storage.storePreKeysLocally(null, keys, cryptoUtils.bytesToHex, TEST_USER);

    for (let i = 0; i < keys.length; i++) {
      const retrieved = await storage.getStoredPrivateKey('oneTime', 100 + i, cryptoUtils.hexToBytes, TEST_USER);
      expect(cryptoUtils.bytesToHex(retrieved)).toBe(cryptoUtils.bytesToHex(keys[i].privateKey));
    }
  });

  it('should remove used one-time key', async () => {
    const keys = cryptoUtils.generateOneTimePreKeys('s', 100, 5);
    await storage.storePreKeysLocally(null, keys, cryptoUtils.bytesToHex, TEST_USER);

    await storage.removeUsedOneTimeKey(102, TEST_USER);

    expect(await storage.getStoredPrivateKey('oneTime', 102, cryptoUtils.hexToBytes, TEST_USER)).toBeNull();
    // Others should still exist
    expect(await storage.getStoredPrivateKey('oneTime', 100, cryptoUtils.hexToBytes, TEST_USER)).not.toBeNull();
    expect(await storage.getStoredPrivateKey('oneTime', 103, cryptoUtils.hexToBytes, TEST_USER)).not.toBeNull();
  });

  it('should store both signed and one-time in single call', async () => {
    const salt = cryptoUtils.generateSalt();
    const kp = cryptoUtils.deriveKeyPairFromPassphrase('combo', salt);
    const signed = cryptoUtils.generateSignedPreKey('combo', kp.privateKey, 1);
    const otks = cryptoUtils.generateOneTimePreKeys('combo', 10, 3);

    await storage.storePreKeysLocally(signed, otks, cryptoUtils.bytesToHex, TEST_USER);

    expect(await storage.getStoredPrivateKey('signed', 1, cryptoUtils.hexToBytes, TEST_USER)).not.toBeNull();
    expect(await storage.getStoredPrivateKey('oneTime', 10, cryptoUtils.hexToBytes, TEST_USER)).not.toBeNull();
    expect(await storage.getStoredPrivateKey('oneTime', 11, cryptoUtils.hexToBytes, TEST_USER)).not.toBeNull();
    expect(await storage.getStoredPrivateKey('oneTime', 12, cryptoUtils.hexToBytes, TEST_USER)).not.toBeNull();
  });

  it('should return null for non-existent keys', async () => {
    expect(await storage.getStoredPrivateKey('signed', 999, cryptoUtils.hexToBytes, TEST_USER)).toBeNull();
    expect(await storage.getStoredPrivateKey('oneTime', 999, cryptoUtils.hexToBytes, TEST_USER)).toBeNull();
  });
});

describe('Public Key Bundle', () => {
  it('should create bundle without pre-keys', () => {
    const salt = cryptoUtils.generateSalt();
    const kp = cryptoUtils.deriveKeyPairFromPassphrase('b', salt);
    const bundle = cryptoUtils.createPublicKeyBundle(kp);

    expect(bundle.identity_key).toBeTruthy();
    expect(bundle.signed_pre_key).toBeUndefined();
    expect(bundle.one_time_pre_keys).toBeUndefined();
  });

  it('should create bundle with pre-keys', () => {
    const salt = cryptoUtils.generateSalt();
    const kp = cryptoUtils.deriveKeyPairFromPassphrase('b', salt);
    const bundle = cryptoUtils.createPublicKeyBundle(kp, 'b', true);

    expect(bundle.identity_key).toBeTruthy();
    expect(bundle.signed_pre_key).toBeTruthy();
    expect(bundle.signed_pre_key.key_id).toBe(1);
    expect(bundle.signed_pre_key.public_key).toBeTruthy();
    expect(bundle.signed_pre_key.signature).toBeTruthy();
    expect(bundle.signed_pre_key.timestamp).toBeGreaterThan(0);
    expect(bundle.one_time_pre_keys.length).toBe(cryptoUtils.PREKEY_CONFIG.INITIAL_ONETIME_KEYS);
  });

  it('should attach raw key objects for storage', () => {
    const salt = cryptoUtils.generateSalt();
    const kp = cryptoUtils.deriveKeyPairFromPassphrase('b', salt);
    const bundle = cryptoUtils.createPublicKeyBundle(kp, 'b', true);

    expect(bundle._signedPreKey).toBeTruthy();
    expect(bundle._signedPreKey.privateKey).toBeInstanceOf(Uint8Array);
    expect(bundle._oneTimePreKeys).toBeTruthy();
    expect(bundle._oneTimePreKeys.length).toBe(cryptoUtils.PREKEY_CONFIG.INITIAL_ONETIME_KEYS);
    expect(bundle._oneTimePreKeys[0].privateKey).toBeInstanceOf(Uint8Array);
  });

  it('should throw if keyPair has no public key', () => {
    expect(() => cryptoUtils.createPublicKeyBundle({})).toThrow('Public key is missing');
    expect(() => cryptoUtils.createPublicKeyBundle(null)).toThrow();
  });

  it('should not include private keys in serialized bundle', () => {
    const salt = cryptoUtils.generateSalt();
    const kp = cryptoUtils.deriveKeyPairFromPassphrase('b', salt);
    const bundle = cryptoUtils.createPublicKeyBundle(kp, 'b', true);

    // The public bundle fields should only have public data
    expect(bundle.signed_pre_key.private_key).toBeUndefined();
    expect(bundle.signed_pre_key.privateKey).toBeUndefined();
    for (const otk of bundle.one_time_pre_keys) {
      expect(otk.private_key).toBeUndefined();
      expect(otk.privateKey).toBeUndefined();
    }
  });
});

describe('Import Public Key From Bundle', () => {
  it('should import public key from bundle', () => {
    const salt = cryptoUtils.generateSalt();
    const kp = cryptoUtils.deriveKeyPairFromPassphrase('import', salt);
    const bundle = cryptoUtils.createPublicKeyBundle(kp);

    const imported = cryptoUtils.importPublicKeyFromBundle(bundle);

    expect(imported).toBeInstanceOf(Uint8Array);
    expect(cryptoUtils.bytesToHex(imported)).toBe(cryptoUtils.bytesToHex(kp.publicKey));
  });
});