/**
 * Cryptographic utility functions and conversions.
 * 
 * Note: All storage operations (passphrase, pre-keys) have been moved
 * to storage.js which uses IndexedDB. This module only contains pure
 * cryptographic functions with no side effects.
 * 
 * @module crypto/utils
 */

import { pbkdf2 } from '@noble/hashes/pbkdf2';
import { sha512 } from '@noble/hashes/sha512';
import { utf8ToBytes, hexToBytes, bytesToHex, randomBytes } from '@noble/hashes/utils';
import { x25519 } from '@noble/curves/ed25519';
import * as ed25519 from '@noble/ed25519';

ed25519.etc.sha512Sync = (...m) => sha512(ed25519.etc.concatBytes(...m));

export { bytesToHex, hexToBytes };

const DOMAIN_SIGNED = 'E2E_SIGNED_PREKEY_v1';
const DOMAIN_ONETIME = 'E2E_ONETIME_PREKEY_v1';
const PBKDF2_ITERATIONS = 100_000;

export const PREKEY_CONFIG = {
  INITIAL_ONETIME_KEYS: 10,
  REPLENISH_THRESHOLD: 5,
  REPLENISH_BATCH_SIZE: 10,
  SIGNED_KEY_ROTATION_MS: 24 * 60 * 60 * 1000
};

export function arrayBufferToBase64(buffer) {
  return btoa(String.fromCharCode(...new Uint8Array(buffer)));
}

export function base64ToArrayBuffer(base64) {
  const bin = atob(base64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes.buffer;
}

export function generateSalt() {
  return crypto.getRandomValues(new Uint8Array(32));
}

export function generateChatNonce() {
  return crypto.getRandomValues(new Uint8Array(32));
}

export function deriveKeyPairFromPassphrase(passphrase, saltInput) {
  const passBytes = utf8ToBytes(passphrase);
  let salt;
  if (typeof saltInput === 'string') {
    salt = hexToBytes(saltInput);
  } else if (saltInput instanceof ArrayBuffer) {
    salt = new Uint8Array(saltInput);
  } else if (saltInput instanceof Uint8Array) {
    salt = saltInput;
  } else {
    throw new Error('Invalid salt: must be hex string, ArrayBuffer, or Uint8Array');
  }
  const seed = pbkdf2(sha512, passBytes, salt, { c: PBKDF2_ITERATIONS, dkLen: 32 });
  return { publicKey: x25519.getPublicKey(seed), privateKey: seed };
}

export function generatePreKeyPair(passphrase, domain, keyId) {
  const salt = randomBytes(32);
  const domainBytes = new TextEncoder().encode(domain);
  const keyIdBytes = new Uint8Array(4);
  new DataView(keyIdBytes.buffer).setUint32(0, keyId, false);
  const tsBytes = new Uint8Array(8);
  new DataView(tsBytes.buffer).setBigUint64(0, BigInt(Date.now()), false);
  const entropy = randomBytes(16);

  const combined = new Uint8Array(
    salt.length + domainBytes.length + keyIdBytes.length + tsBytes.length + entropy.length
  );
  let o = 0;
  for (const part of [salt, domainBytes, keyIdBytes, tsBytes, entropy]) {
    combined.set(part, o);
    o += part.length;
  }

  const priv = pbkdf2(sha512, new TextEncoder().encode(passphrase), combined, {
    c: PBKDF2_ITERATIONS,
    dkLen: 32
  });
  return { privateKey: priv, publicKey: x25519.getPublicKey(priv), keyId, timestamp: Date.now() };
}

export function generateSignedPreKey(passphrase, identityPrivateKey, keyId) {
  const pair = generatePreKeyPair(passphrase, DOMAIN_SIGNED, keyId);

  const keyIdBytes = new Uint8Array(4);
  new DataView(keyIdBytes.buffer).setUint32(0, keyId, false);
  const tsBytes = new Uint8Array(8);
  new DataView(tsBytes.buffer).setBigUint64(0, BigInt(pair.timestamp), false);

  const payload = new Uint8Array(keyIdBytes.length + pair.publicKey.length + tsBytes.length);
  payload.set(keyIdBytes);
  payload.set(pair.publicKey, keyIdBytes.length);
  payload.set(tsBytes, keyIdBytes.length + pair.publicKey.length);

  return {
    keyId,
    publicKey: pair.publicKey,
    privateKey: pair.privateKey,
    signature: ed25519.sign(payload, identityPrivateKey),
    timestamp: pair.timestamp
  };
}

export function generateOneTimePreKeys(passphrase, startId, count) {
  return Array.from({ length: count }, (_, i) => {
    const pair = generatePreKeyPair(passphrase, DOMAIN_ONETIME, startId + i);
    return {
      keyId: startId + i,
      publicKey: pair.publicKey,
      privateKey: pair.privateKey,
      timestamp: pair.timestamp
    };
  });
}

export function verifySignedPreKey(signedPreKey, identityPublicKey) {
  try {
    const keyIdBytes = new Uint8Array(4);
    new DataView(keyIdBytes.buffer).setUint32(0, signedPreKey.key_id, false);
    const pubBytes = hexToBytes(signedPreKey.public_key);
    const tsBytes = new Uint8Array(8);
    new DataView(tsBytes.buffer).setBigUint64(0, BigInt(signedPreKey.timestamp), false);

    const payload = new Uint8Array(keyIdBytes.length + pubBytes.length + tsBytes.length);
    payload.set(keyIdBytes);
    payload.set(pubBytes, keyIdBytes.length);
    payload.set(tsBytes, keyIdBytes.length + pubBytes.length);

    return ed25519.verify(hexToBytes(signedPreKey.signature), payload, identityPublicKey);
  } catch (e) {
    console.error('[CryptoUtils] Verify signed pre-key error:', e);
    return false;
  }
}

/**
 * Create a public key bundle for server registration.
 * 
 * If includePreKeys is true, generates pre-keys and attaches raw key
 * objects as _signedPreKey / _oneTimePreKeys so the caller can store
 * the private portions via storage.js.
 * 
 * @param {Object} keyPair - User's identity key pair
 * @param {string} passphrase - E2E passphrase for pre-key derivation
 * @param {boolean} includePreKeys - Whether to generate pre-keys
 * @returns {Object} Public key bundle for server
 */
export function createPublicKeyBundle(keyPair, passphrase = null, includePreKeys = false) {
  if (!keyPair?.publicKey) throw new Error('Public key is missing');

  const bundle = { identity_key: bytesToHex(keyPair.publicKey) };

  if (includePreKeys && passphrase) {
    const spk = generateSignedPreKey(passphrase, keyPair.privateKey, 1);
    bundle.signed_pre_key = {
      key_id: spk.keyId,
      public_key: bytesToHex(spk.publicKey),
      signature: bytesToHex(spk.signature),
      timestamp: spk.timestamp
    };

    const otks = generateOneTimePreKeys(passphrase, 1, PREKEY_CONFIG.INITIAL_ONETIME_KEYS);
    bundle.one_time_pre_keys = otks.map(k => ({
      key_id: k.keyId,
      public_key: bytesToHex(k.publicKey)
    }));

    // Attach raw keys for caller to store via storage.js
    bundle._signedPreKey = spk;
    bundle._oneTimePreKeys = otks;
  }

  return bundle;
}

export function importPublicKeyFromBundle(bundle) {
  return hexToBytes(bundle.identity_key);
}