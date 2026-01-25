import { describe, it, expect, beforeEach } from 'vitest';
import * as cryptoUtils from '@crypto/utils.js';
import * as ed25519 from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha512';

ed25519.etc.sha512Sync = (...m) => sha512(ed25519.etc.concatBytes(...m));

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

  it('should generate correct number of one-time pre-keys', () => {
    const keys = cryptoUtils.generateOneTimePreKeys('test', 1, 10);
    expect(keys.length).toBe(10);
  });

  it('should generate unique keys', () => {
    const keys = cryptoUtils.generateOneTimePreKeys('test', 1, 10);
    const pubs = new Set(keys.map(k => cryptoUtils.bytesToHex(k.publicKey)));
    expect(pubs.size).toBe(10);
  });

  it('should be non-deterministic', () => {
    const salt = cryptoUtils.generateSalt();
    const kp = cryptoUtils.deriveKeyPairFromPassphrase('t', salt);
    const s1 = cryptoUtils.generateSignedPreKey('t', kp.privateKey, 1);
    const s2 = cryptoUtils.generateSignedPreKey('t', kp.privateKey, 1);
    expect(cryptoUtils.bytesToHex(s1.publicKey)).not.toBe(cryptoUtils.bytesToHex(s2.publicKey));
  });
});

describe('Signed Pre-Key Verification', () => {
  it('should verify valid signature', () => {
    const sigPriv = ed25519.utils.randomPrivateKey();
    const sigPub = ed25519.getPublicKey(sigPriv);
    const signed = cryptoUtils.generateSignedPreKey('test', sigPriv, 1);
    const bundle = { key_id: signed.keyId, public_key: cryptoUtils.bytesToHex(signed.publicKey), signature: cryptoUtils.bytesToHex(signed.signature), timestamp: signed.timestamp };
    expect(cryptoUtils.verifySignedPreKey(bundle, sigPub)).toBe(true);
  });

  it('should reject tampered key', () => {
    const sigPriv = ed25519.utils.randomPrivateKey();
    const sigPub = ed25519.getPublicKey(sigPriv);
    const signed = cryptoUtils.generateSignedPreKey('test', sigPriv, 1);
    const bundle = { key_id: signed.keyId, public_key: cryptoUtils.bytesToHex(cryptoUtils.generateSalt()), signature: cryptoUtils.bytesToHex(signed.signature), timestamp: signed.timestamp };
    expect(cryptoUtils.verifySignedPreKey(bundle, sigPub)).toBe(false);
  });

  it('should reject wrong signer', () => {
    const sigPriv = ed25519.utils.randomPrivateKey();
    const wrongPub = ed25519.getPublicKey(ed25519.utils.randomPrivateKey());
    const signed = cryptoUtils.generateSignedPreKey('test', sigPriv, 1);
    const bundle = { key_id: signed.keyId, public_key: cryptoUtils.bytesToHex(signed.publicKey), signature: cryptoUtils.bytesToHex(signed.signature), timestamp: signed.timestamp };
    expect(cryptoUtils.verifySignedPreKey(bundle, wrongPub)).toBe(false);
  });
});

describe('Pre-Key Storage', () => {
  beforeEach(() => { cryptoUtils.clearStoredPreKeys(); });

  it('should store and retrieve signed key', () => {
    const salt = cryptoUtils.generateSalt();
    const kp = cryptoUtils.deriveKeyPairFromPassphrase('s', salt);
    const signed = cryptoUtils.generateSignedPreKey('s', kp.privateKey, 42);
    cryptoUtils.storePreKeysLocally(signed, null);
    const retrieved = cryptoUtils.getStoredPrivateKey('signed', 42);
    expect(cryptoUtils.bytesToHex(retrieved)).toBe(cryptoUtils.bytesToHex(signed.privateKey));
  });

  it('should store and retrieve one-time key', () => {
    const keys = cryptoUtils.generateOneTimePreKeys('s', 100, 5);
    cryptoUtils.storePreKeysLocally(null, keys);
    const retrieved = cryptoUtils.getStoredPrivateKey('oneTime', 102);
    expect(cryptoUtils.bytesToHex(retrieved)).toBe(cryptoUtils.bytesToHex(keys[2].privateKey));
  });

  it('should remove used one-time key', () => {
    const keys = cryptoUtils.generateOneTimePreKeys('s', 100, 5);
    cryptoUtils.storePreKeysLocally(null, keys);
    cryptoUtils.removeUsedOneTimeKey(102);
    expect(cryptoUtils.getStoredPrivateKey('oneTime', 102)).toBeNull();
  });
});

describe('Public Key Bundle', () => {
  it('should create bundle with pre-keys', () => {
    const salt = cryptoUtils.generateSalt();
    const kp = cryptoUtils.deriveKeyPairFromPassphrase('b', salt);
    const bundle = cryptoUtils.createPublicKeyBundle(kp, 'b', true);
    expect(bundle.identity_key).toBeTruthy();
    expect(bundle.signed_pre_key).toBeTruthy();
    expect(bundle.signed_pre_key.key_id).toBeTruthy();
    expect(bundle.one_time_pre_keys.length).toBe(cryptoUtils.PREKEY_CONFIG.INITIAL_ONETIME_KEYS);
  });
});