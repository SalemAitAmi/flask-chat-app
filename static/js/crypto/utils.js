/**
 * Cryptographic utility functions and conversions.
 * @module crypto/utils
 */

import { pbkdf2 } from 'https://esm.sh/@noble/hashes@1.3.0/pbkdf2';
import { sha512 } from 'https://esm.sh/@noble/hashes@1.3.0/sha512';
import { utf8ToBytes, hexToBytes, bytesToHex } from 'https://esm.sh/@noble/hashes@1.3.0/utils';

/**
 * Convert ArrayBuffer to Base64 string.
 * @param {ArrayBuffer|Uint8Array} buffer - Input buffer
 * @returns {string} Base64 encoded string
 */
export function arrayBufferToBase64(buffer) {
    let binary = String.fromCharCode(...new Uint8Array(buffer));
    return btoa(binary);
}

/**
 * Convert Base64 string to ArrayBuffer.
 * @param {string} base64 - Base64 encoded string
 * @returns {ArrayBuffer} Decoded buffer
 */
export function base64ToArrayBuffer(base64) {
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer;
}

/**
 * Generate cryptographically secure random salt.
 * @returns {Uint8Array} 32-byte random salt
 */
export function generateSalt() {
    return crypto.getRandomValues(new Uint8Array(32));
}

/**
 * Generate random chat nonce.
 * @returns {Uint8Array} 32-byte random nonce
 */
export function generateChatNonce() {
    return crypto.getRandomValues(new Uint8Array(32));
}

/**
 * Derive key pair from passphrase using PBKDF2.
 * @param {string} passphrase - User passphrase
 * @param {string|ArrayBuffer|Uint8Array} saltInput - Salt for key derivation
 * @returns {Object} Key pair with publicKey and privateKey
 */
export function deriveKeyPairFromPassphrase(passphrase, saltInput) {
    const { x25519 } = window.cryptoLibs;
    const passphraseBytes = utf8ToBytes(passphrase);

    let salt;
    if (typeof saltInput === 'string') {
        salt = hexToBytes(saltInput);
    } else if (saltInput instanceof ArrayBuffer) {
        salt = new Uint8Array(saltInput);
    } else if (saltInput instanceof Uint8Array) {
        salt = saltInput;
    } else {
        throw new Error('Invalid salt: must be a hex string or Uint8Array');
    }

    const seed = pbkdf2(sha512, passphraseBytes, salt, { c: 100_000, dkLen: 32 });
    const privateKey = seed;
    const publicKey = x25519.getPublicKey(privateKey);

    return { publicKey, privateKey };
}

/**
 * Create public key bundle from key pair.
 * @param {Object} keyPair - Key pair object
 * @returns {Object} Public key bundle
 */
export function createPublicKeyBundle(keyPair) {
    if (!keyPair?.publicKey) {
        throw new Error("Public key is missing");
    }
    return {
        identity_key: bytesToHex(keyPair.publicKey)
    };
}

/**
 * Import public key from bundle.
 * @param {Object} bundle - Public key bundle
 * @returns {Uint8Array} Public key bytes
 */
export function importPublicKeyFromBundle(bundle) {
    const publicKeyHex = bundle.identity_key;
    return hexToBytes(publicKeyHex);
}

/**
 * Store E2E passphrase in localStorage.
 * @param {string} passphrase - Passphrase to store
 */
export function storeE2EPassphrase(passphrase) {
    try {
        if (typeof localStorage !== 'undefined') {
            localStorage.setItem('e2e_passphrase', passphrase);
            console.warn('Warning: Passphrase stored in localStorage (demo only). Use secure storage in production.');
        }
    } catch (err) {
        console.error('Failed to store passphrase:', err);
    }
}

/**
 * Retrieve E2E passphrase from localStorage.
 * @returns {string|null} Stored passphrase or null
 */
export function getStoredE2EPassphrase() {
    try {
        if (typeof localStorage !== 'undefined') {
            return localStorage.getItem('e2e_passphrase');
        }
    } catch (err) {
        console.error('Failed to retrieve passphrase:', err);
    }
    return null;
}

/**
 * Clear stored E2E passphrase.
 */
export function clearStoredE2EPassphrase() {
    try {
        if (typeof localStorage !== 'undefined') {
            localStorage.removeItem('e2e_passphrase');
            console.info('E2E passphrase cleared from localStorage.');
        }
    } catch (err) {
        console.error('Failed to clear passphrase:', err);
    }
}