/**
 * Cryptographic utility functions and conversions.
 * 
 * Storage functions (storePreKeysLocally, getStoredPrivateKey, etc.) remain here
 * for backward compatibility with unit tests. Production code should use storage.js
 * which provides IndexedDB-backed async equivalents.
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
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes.buffer;
}

export function generateSalt() {
    return crypto.getRandomValues(new Uint8Array(32));
}

export function generateChatNonce() {
    return crypto.getRandomValues(new Uint8Array(32));
}

export function deriveKeyPairFromPassphrase(passphrase, saltInput) {
    const passphraseBytes = utf8ToBytes(passphrase);
    let salt;
    if (typeof saltInput === 'string') salt = hexToBytes(saltInput);
    else if (saltInput instanceof ArrayBuffer) salt = new Uint8Array(saltInput);
    else if (saltInput instanceof Uint8Array) salt = saltInput;
    else throw new Error('Invalid salt: must be a hex string or Uint8Array');

    const seed = pbkdf2(sha512, passphraseBytes, salt, { c: PBKDF2_ITERATIONS, dkLen: 32 });
    return { publicKey: x25519.getPublicKey(seed), privateKey: seed };
}

export function generatePreKeyPair(passphrase, domain, keyId) {
    const salt = randomBytes(32);
    const domainBytes = new TextEncoder().encode(domain);
    const keyIdBytes = new Uint8Array(4);
    new DataView(keyIdBytes.buffer).setUint32(0, keyId, false);
    const timestampBytes = new Uint8Array(8);
    const timestamp = Date.now();
    new DataView(timestampBytes.buffer).setBigUint64(0, BigInt(timestamp), false);
    const entropy = randomBytes(16);

    const combinedSalt = new Uint8Array(salt.length + domainBytes.length + keyIdBytes.length + timestampBytes.length + entropy.length);
    let o = 0;
    combinedSalt.set(salt, o); o += salt.length;
    combinedSalt.set(domainBytes, o); o += domainBytes.length;
    combinedSalt.set(keyIdBytes, o); o += keyIdBytes.length;
    combinedSalt.set(timestampBytes, o); o += timestampBytes.length;
    combinedSalt.set(entropy, o);

    const privateKey = pbkdf2(sha512, new TextEncoder().encode(passphrase), combinedSalt, { c: PBKDF2_ITERATIONS, dkLen: 32 });
    return { privateKey, publicKey: x25519.getPublicKey(privateKey), keyId, timestamp };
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
        keyId, publicKey: pair.publicKey, privateKey: pair.privateKey,
        signature: ed25519.sign(payload, identityPrivateKey), timestamp: pair.timestamp
    };
}

export function generateOneTimePreKeys(passphrase, startId, count) {
    const keys = new Array(count);
    for (let i = 0; i < count; i++) {
        const pair = generatePreKeyPair(passphrase, DOMAIN_ONETIME, startId + i);
        keys[i] = { keyId: startId + i, publicKey: pair.publicKey, privateKey: pair.privateKey, timestamp: pair.timestamp };
    }
    return keys;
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
        console.error('[CryptoUtils] Error verifying signed pre-key:', e);
        return false;
    }
}

/**
 * Store pre-key private portions in localStorage.
 * @deprecated Use storage.js storePreKeysLocally (IndexedDB) for production.
 */
export function storePreKeysLocally(signedPreKey, oneTimePreKeys) {
    try {
        const preKeyData = JSON.parse(localStorage.getItem('e2e_prekeys') || '{}');
        if (signedPreKey) {
            preKeyData.signed = { keyId: signedPreKey.keyId, privateKey: bytesToHex(signedPreKey.privateKey) };
        }
        if (oneTimePreKeys?.length > 0) {
            if (!preKeyData.oneTime) preKeyData.oneTime = {};
            for (const key of oneTimePreKeys) preKeyData.oneTime[key.keyId] = bytesToHex(key.privateKey);
        }
        localStorage.setItem('e2e_prekeys', JSON.stringify(preKeyData));
    } catch (e) { console.error('[CryptoUtils] Error storing pre-keys:', e); }
}

/**
 * @deprecated Use storage.js getStoredPrivateKey (IndexedDB) for production.
 */
export function getStoredPrivateKey(type, keyId) {
    try {
        const stored = localStorage.getItem('e2e_prekeys');
        if (!stored) return null;
        const data = JSON.parse(stored);
        if (type === 'signed' && data.signed?.keyId === keyId) return hexToBytes(data.signed.privateKey);
        if (type === 'oneTime' && data.oneTime?.[keyId]) return hexToBytes(data.oneTime[keyId]);
        return null;
    } catch { return null; }
}

/**
 * @deprecated Use storage.js removeUsedOneTimeKey (IndexedDB) for production.
 */
export function removeUsedOneTimeKey(keyId) {
    try {
        const stored = localStorage.getItem('e2e_prekeys');
        if (!stored) return;
        const data = JSON.parse(stored);
        if (data.oneTime?.[keyId]) { delete data.oneTime[keyId]; localStorage.setItem('e2e_prekeys', JSON.stringify(data)); }
    } catch (e) { console.error('[CryptoUtils] Error removing key:', e); }
}

/**
 * @deprecated Use storage.js clearStoredPreKeys (IndexedDB) for production.
 */
export function clearStoredPreKeys() {
    try { localStorage.removeItem('e2e_prekeys'); } catch {}
}

export function createPublicKeyBundle(keyPair, passphrase = null, includePreKeys = false) {
    if (!keyPair?.publicKey) throw new Error("Public key is missing");
    const bundle = { identity_key: bytesToHex(keyPair.publicKey) };

    if (includePreKeys && passphrase) {
        const signedPreKey = generateSignedPreKey(passphrase, keyPair.privateKey, 1);
        bundle.signed_pre_key = {
            key_id: signedPreKey.keyId, public_key: bytesToHex(signedPreKey.publicKey),
            signature: bytesToHex(signedPreKey.signature), timestamp: signedPreKey.timestamp
        };
        const otpKeys = generateOneTimePreKeys(passphrase, 1, PREKEY_CONFIG.INITIAL_ONETIME_KEYS);
        bundle.one_time_pre_keys = otpKeys.map(k => ({ key_id: k.keyId, public_key: bytesToHex(k.publicKey) }));
        // Store locally via legacy localStorage (tests only; production uses storage.js worker path)
        storePreKeysLocally(signedPreKey, otpKeys);
    }
    return bundle;
}

export function importPublicKeyFromBundle(bundle) {
    return hexToBytes(bundle.identity_key);
}

/** @deprecated Use storage.js storePassphrase (sessionStorage) for production. */
export function storeE2EPassphrase(passphrase) {
    try { localStorage.setItem('e2e_passphrase', passphrase); } catch {}
}

/** @deprecated Use storage.js getStoredPassphrase (sessionStorage) for production. */
export function getStoredE2EPassphrase() {
    try { return localStorage.getItem('e2e_passphrase'); } catch { return null; }
}

/** @deprecated Use storage.js clearStoredPassphrase (sessionStorage) for production. */
export function clearStoredE2EPassphrase() {
    try { localStorage.removeItem('e2e_passphrase'); } catch {}
}