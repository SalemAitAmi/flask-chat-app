/**
 * Cryptographic utility functions and conversions.
 * @module crypto/utils
 */

import { pbkdf2 } from 'https://esm.sh/@noble/hashes@1.3.0/pbkdf2';
import { sha512 } from 'https://esm.sh/@noble/hashes@1.3.0/sha512';
import { utf8ToBytes, hexToBytes, bytesToHex, randomBytes } from 'https://esm.sh/@noble/hashes@1.3.0/utils';
import { x25519 } from 'https://esm.sh/@noble/curves@1.2.0/ed25519';
import * as ed25519 from 'https://esm.sh/@noble/ed25519@2.0.0';

// Enable synchronous ed25519 methods by providing sha512
ed25519.etc.sha512Sync = (...m) => sha512(ed25519.etc.concatBytes(...m));

// Re-export for convenience
export { bytesToHex, hexToBytes };

// Domain separation constants for KDF
const DOMAIN_SIGNED = 'E2E_SIGNED_PREKEY_v1';
const DOMAIN_ONETIME = 'E2E_ONETIME_PREKEY_v1';

// PBKDF2 configuration - following OWASP recommendations
const PBKDF2_ITERATIONS = 100_000;  // Minimum secure value; consider 310,000+ for high-security

// Pre-key configuration
export const PREKEY_CONFIG = {
    INITIAL_ONETIME_KEYS: 10,      // Generate 10 keys on registration
    REPLENISH_THRESHOLD: 5,         // Replenish when 5 or fewer remain
    REPLENISH_BATCH_SIZE: 10,       // Generate 10 more keys when replenishing
    SIGNED_KEY_ROTATION_MS: 24 * 60 * 60 * 1000  // 24 hours
};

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

    const seed = pbkdf2(sha512, passphraseBytes, salt, { c: PBKDF2_ITERATIONS, dkLen: 32 });
    const privateKey = seed;
    const publicKey = x25519.getPublicKey(privateKey);

    return { publicKey, privateKey };
}

/**
 * Generate a new pre-key pair using KDF for forward secrecy.
 * Uses PBKDF2 with random salt to ensure keys are not deterministically derivable.
 * 
 * @param {string} passphrase - E2E passphrase
 * @param {string} domain - Domain separation string
 * @param {number} keyId - Key identifier
 * @returns {Object} Key pair with privateKey, publicKey, keyId, and timestamp
 */
export function generatePreKeyPair(passphrase, domain, keyId) {
    // Generate random salt for this specific key (ensures non-deterministic derivation)
    const salt = randomBytes(32);
    
    // Create unique info with domain separation using bytes directly (avoid string overhead)
    const domainBytes = new TextEncoder().encode(domain);
    const keyIdBytes = new Uint8Array(4);
    new DataView(keyIdBytes.buffer).setUint32(0, keyId, false);
    
    const timestampBytes = new Uint8Array(8);
    const timestamp = Date.now();
    new DataView(timestampBytes.buffer).setBigUint64(0, BigInt(timestamp), false);
    
    const entropy = randomBytes(16);
    
    // Combine all components directly into bytes
    const combinedSalt = new Uint8Array(
        salt.length + domainBytes.length + keyIdBytes.length + timestampBytes.length + entropy.length
    );
    let offset = 0;
    combinedSalt.set(salt, offset); offset += salt.length;
    combinedSalt.set(domainBytes, offset); offset += domainBytes.length;
    combinedSalt.set(keyIdBytes, offset); offset += keyIdBytes.length;
    combinedSalt.set(timestampBytes, offset); offset += timestampBytes.length;
    combinedSalt.set(entropy, offset);
    
    // Use PBKDF2 for key derivation
    const passphraseBytes = new TextEncoder().encode(passphrase);
    const seed = pbkdf2(sha512, passphraseBytes, combinedSalt, { c: PBKDF2_ITERATIONS, dkLen: 32 });
    
    // Generate X25519 key pair from seed
    const privateKey = seed;
    const publicKey = x25519.getPublicKey(privateKey);
    
    return {
        privateKey,
        publicKey,
        keyId,
        timestamp
    };
}

/**
 * Generate and sign a signed pre-key.
 * 
 * @param {string} passphrase - E2E passphrase
 * @param {Uint8Array} identityPrivateKey - User's long-term identity private key for signing
 * @param {number} keyId - Key identifier
 * @returns {Object} Signed pre-key bundle
 */
export function generateSignedPreKey(passphrase, identityPrivateKey, keyId) {
    // Generate the pre-key pair
    const preKeyPair = generatePreKeyPair(passphrase, DOMAIN_SIGNED, keyId);
    
    // Create signature payload: keyId || publicKey || timestamp
    const keyIdBytes = new Uint8Array(4);
    new DataView(keyIdBytes.buffer).setUint32(0, keyId, false);
    
    const timestampBytes = new Uint8Array(8);
    new DataView(timestampBytes.buffer).setBigUint64(0, BigInt(preKeyPair.timestamp), false);
    
    const signaturePayload = new Uint8Array(
        keyIdBytes.length + preKeyPair.publicKey.length + timestampBytes.length
    );
    signaturePayload.set(keyIdBytes);
    signaturePayload.set(preKeyPair.publicKey, keyIdBytes.length);
    signaturePayload.set(timestampBytes, keyIdBytes.length + preKeyPair.publicKey.length);
    
    // Sign with identity private key using Ed25519 (synchronous)
    const signature = ed25519.sign(signaturePayload, identityPrivateKey);
    
    return {
        keyId,
        publicKey: preKeyPair.publicKey,
        privateKey: preKeyPair.privateKey,
        signature,
        timestamp: preKeyPair.timestamp
    };
}

/**
 * Generate a batch of one-time pre-keys.
 * 
 * @param {string} passphrase - E2E passphrase
 * @param {number} startId - Starting key ID
 * @param {number} count - Number of keys to generate
 * @returns {Array} Array of one-time pre-key bundles
 */
export function generateOneTimePreKeys(passphrase, startId, count) {
    // Pre-allocate array to avoid growth overhead
    const keys = new Array(count);
    
    for (let i = 0; i < count; i++) {
        const keyId = startId + i;
        const preKeyPair = generatePreKeyPair(passphrase, DOMAIN_ONETIME, keyId);
        
        keys[i] = {
            keyId,
            publicKey: preKeyPair.publicKey,
            privateKey: preKeyPair.privateKey,
            timestamp: preKeyPair.timestamp
        };
    }
    
    return keys;
}

/**
 * Verify a signed pre-key using the sender's identity public key.
 * 
 * @param {Object} signedPreKey - Signed pre-key bundle from server
 * @param {Uint8Array} identityPublicKey - Sender's identity public key
 * @returns {boolean} True if signature is valid
 */
export function verifySignedPreKey(signedPreKey, identityPublicKey) {
    try {
        const keyIdBytes = new Uint8Array(4);
        new DataView(keyIdBytes.buffer).setUint32(0, signedPreKey.key_id, false);
        
        const publicKeyBytes = hexToBytes(signedPreKey.public_key);
        
        const timestampBytes = new Uint8Array(8);
        new DataView(timestampBytes.buffer).setBigUint64(0, BigInt(signedPreKey.timestamp), false);
        
        const signaturePayload = new Uint8Array(
            keyIdBytes.length + publicKeyBytes.length + timestampBytes.length
        );
        signaturePayload.set(keyIdBytes);
        signaturePayload.set(publicKeyBytes, keyIdBytes.length);
        signaturePayload.set(timestampBytes, keyIdBytes.length + publicKeyBytes.length);
        
        const signatureBytes = hexToBytes(signedPreKey.signature);
        
        // Verify signature using Ed25519 (synchronous)
        const isValid = ed25519.verify(signatureBytes, signaturePayload, identityPublicKey);
        
        if (!isValid) {
            console.warn('[CryptoUtils] Invalid signature on signed pre-key');
        }
        
        return isValid;
    } catch (error) {
        console.error('[CryptoUtils] Error verifying signed pre-key:', error);
        return false;
    }
}

/**
 * Store pre-key private portions locally.
 * Only stores private keys and IDs, no other metadata.
 * 
 * @param {Object} signedPreKey - Signed pre-key to store
 * @param {Array} oneTimePreKeys - One-time pre-keys to store
 */
export function storePreKeysLocally(signedPreKey, oneTimePreKeys) {
    try {
        const stored = localStorage.getItem('e2e_prekeys') || '{}';
        const preKeyData = JSON.parse(stored);
        
        // Store signed pre-key (only private key and ID)
        if (signedPreKey) {
            preKeyData.signed = {
                keyId: signedPreKey.keyId,
                privateKey: bytesToHex(signedPreKey.privateKey)
            };
        }
        
        // Store one-time pre-keys (only private keys and IDs)
        if (oneTimePreKeys && oneTimePreKeys.length > 0) {
            if (!preKeyData.oneTime) {
                preKeyData.oneTime = {};
            }
            
            for (let i = 0; i < oneTimePreKeys.length; i++) {
                const key = oneTimePreKeys[i];
                preKeyData.oneTime[key.keyId] = bytesToHex(key.privateKey);
            }
        }
        
        localStorage.setItem('e2e_prekeys', JSON.stringify(preKeyData));
        console.log('[CryptoUtils] Stored pre-key private portions locally');
    } catch (error) {
        console.error('[CryptoUtils] Error storing pre-keys locally:', error);
    }
}

/**
 * Retrieve a pre-key private key from local storage.
 * 
 * @param {string} type - 'signed' or 'oneTime'
 * @param {number} keyId - Key ID to retrieve
 * @returns {Uint8Array|null} Private key or null if not found
 */
export function getStoredPrivateKey(type, keyId) {
    try {
        const stored = localStorage.getItem('e2e_prekeys');
        if (!stored) return null;
        
        const preKeyData = JSON.parse(stored);
        
        if (type === 'signed' && preKeyData.signed && preKeyData.signed.keyId === keyId) {
            return hexToBytes(preKeyData.signed.privateKey);
        } else if (type === 'oneTime' && preKeyData.oneTime && preKeyData.oneTime[keyId]) {
            return hexToBytes(preKeyData.oneTime[keyId]);
        }
        
        return null;
    } catch (error) {
        console.error('[CryptoUtils] Error retrieving private key:', error);
        return null;
    }
}

/**
 * Remove a used one-time pre-key from local storage.
 * 
 * @param {number} keyId - Key ID to remove
 */
export function removeUsedOneTimeKey(keyId) {
    try {
        const stored = localStorage.getItem('e2e_prekeys');
        if (!stored) return;
        
        const preKeyData = JSON.parse(stored);
        if (preKeyData.oneTime && preKeyData.oneTime[keyId]) {
            delete preKeyData.oneTime[keyId];
            localStorage.setItem('e2e_prekeys', JSON.stringify(preKeyData));
            console.log(`[CryptoUtils] Removed used one-time key ${keyId}`);
        }
    } catch (error) {
        console.error('[CryptoUtils] Error removing used key:', error);
    }
}

/**
 * Clear all stored pre-keys (for logout/cleanup).
 */
export function clearStoredPreKeys() {
    try {
        localStorage.removeItem('e2e_prekeys');
        console.log('[CryptoUtils] Cleared stored pre-keys');
    } catch (error) {
        console.error('[CryptoUtils] Error clearing pre-keys:', error);
    }
}

/**
 * Create public key bundle from key pair with optional pre-keys.
 * @param {Object} keyPair - Key pair object
 * @param {string} passphrase - E2E passphrase for pre-key generation (optional)
 * @param {boolean} includePreKeys - Whether to generate and include pre-keys
 * @returns {Object} Public key bundle with optional pre-keys
 */
export function createPublicKeyBundle(keyPair, passphrase = null, includePreKeys = false) {
    if (!keyPair?.publicKey) {
        throw new Error("Public key is missing");
    }
    
    const bundle = {
        identity_key: bytesToHex(keyPair.publicKey)
    };
    
    // Generate pre-keys if passphrase provided and includePreKeys is true
    if (includePreKeys && passphrase) {
        // Generate signed pre-key
        const signedPreKey = generateSignedPreKey(passphrase, keyPair.privateKey, 1);
        bundle.signed_pre_key = {
            key_id: signedPreKey.keyId,
            public_key: bytesToHex(signedPreKey.publicKey),
            signature: bytesToHex(signedPreKey.signature),
            timestamp: signedPreKey.timestamp
        };
        
        // Generate initial batch of one-time pre-keys (reduced from 100 to 10)
        const oneTimePreKeys = generateOneTimePreKeys(passphrase, 1, PREKEY_CONFIG.INITIAL_ONETIME_KEYS);
        bundle.one_time_pre_keys = new Array(oneTimePreKeys.length);
        for (let i = 0; i < oneTimePreKeys.length; i++) {
            bundle.one_time_pre_keys[i] = {
                key_id: oneTimePreKeys[i].keyId,
                public_key: bytesToHex(oneTimePreKeys[i].publicKey)
            };
        }
        
        // Store private portions locally
        storePreKeysLocally(signedPreKey, oneTimePreKeys);
    }
    
    return bundle;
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