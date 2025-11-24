/**
 * Web Worker for background pre-key generation.
 * Keeps UI responsive during computationally intensive key derivation.
 * @module crypto/prekey-worker
 */

import { pbkdf2 } from 'https://esm.sh/@noble/hashes@1.3.0/pbkdf2';
import { sha512 } from 'https://esm.sh/@noble/hashes@1.3.0/sha512';
import { bytesToHex, randomBytes } from 'https://esm.sh/@noble/hashes@1.3.0/utils';
import { x25519 } from 'https://esm.sh/@noble/curves@1.2.0/ed25519';
import * as ed25519 from 'https://esm.sh/@noble/ed25519@2.0.0';

// Enable synchronous ed25519 methods
ed25519.etc.sha512Sync = (...m) => sha512(ed25519.etc.concatBytes(...m));

// Constants
const DOMAIN_SIGNED = 'E2E_SIGNED_PREKEY_v1';
const DOMAIN_ONETIME = 'E2E_ONETIME_PREKEY_v1';
const PBKDF2_ITERATIONS = 100_000;

// Worker log prefix for visual distinction
const LOG_PREFIX = '🔐 [PreKeyWorker]';

/**
 * Log info message with worker prefix.
 */
function logInfo(...args) {
    console.log(`%c${LOG_PREFIX}`, 'color: #9333ea; font-weight: bold', ...args);
}

/**
 * Log success message with worker prefix.
 */
function logSuccess(...args) {
    console.log(`%c${LOG_PREFIX} ✓`, 'color: #22c55e; font-weight: bold', ...args);
}

/**
 * Log error message with worker prefix.
 */
function logError(...args) {
    console.error(`%c${LOG_PREFIX} ✗`, 'color: #ef4444; font-weight: bold', ...args);
}

/**
 * Log warning message with worker prefix.
 */
function logWarn(...args) {
    console.warn(`%c${LOG_PREFIX} ⚠`, 'color: #f59e0b; font-weight: bold', ...args);
}

/**
 * Generate a pre-key pair using PBKDF2.
 */
function generatePreKeyPair(passphrase, domain, keyId) {
    const salt = randomBytes(32);
    const domainBytes = new TextEncoder().encode(domain);
    const keyIdBytes = new Uint8Array(4);
    new DataView(keyIdBytes.buffer).setUint32(0, keyId, false);
    
    const timestampBytes = new Uint8Array(8);
    const timestamp = Date.now();
    new DataView(timestampBytes.buffer).setBigUint64(0, BigInt(timestamp), false);
    
    const entropy = randomBytes(16);
    
    const combinedSalt = new Uint8Array(
        salt.length + domainBytes.length + keyIdBytes.length + timestampBytes.length + entropy.length
    );
    let offset = 0;
    combinedSalt.set(salt, offset); offset += salt.length;
    combinedSalt.set(domainBytes, offset); offset += domainBytes.length;
    combinedSalt.set(keyIdBytes, offset); offset += keyIdBytes.length;
    combinedSalt.set(timestampBytes, offset); offset += timestampBytes.length;
    combinedSalt.set(entropy, offset);
    
    const passphraseBytes = new TextEncoder().encode(passphrase);
    const seed = pbkdf2(sha512, passphraseBytes, combinedSalt, { c: PBKDF2_ITERATIONS, dkLen: 32 });
    
    const privateKey = seed;
    const publicKey = x25519.getPublicKey(privateKey);
    
    return { privateKey, publicKey, keyId, timestamp };
}

/**
 * Generate and sign a signed pre-key.
 */
function generateSignedPreKey(passphrase, identityPrivateKey, keyId) {
    const startTime = performance.now();
    logInfo(`Generating signed pre-key (keyId: ${keyId})...`);
    
    const preKeyPair = generatePreKeyPair(passphrase, DOMAIN_SIGNED, keyId);
    
    // Create signature payload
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
    
    const signature = ed25519.sign(signaturePayload, identityPrivateKey);
    
    const elapsed = (performance.now() - startTime).toFixed(2);
    logSuccess(`Signed pre-key generated in ${elapsed}ms`);
    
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
 */
function generateOneTimePreKeys(passphrase, startId, count) {
    const startTime = performance.now();
    logInfo(`Generating ${count} one-time pre-keys (startId: ${startId})...`);
    
    // Pre-allocate array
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
        
        // Log progress for larger batches
        if (count >= 5 && (i + 1) % 5 === 0) {
            const progress = ((i + 1) / count * 100).toFixed(0);
            logInfo(`Progress: ${i + 1}/${count} keys (${progress}%)`);
        }
    }
    
    const elapsed = (performance.now() - startTime).toFixed(2);
    const avgPerKey = (parseFloat(elapsed) / count).toFixed(2);
    logSuccess(`Generated ${count} one-time pre-keys in ${elapsed}ms (avg: ${avgPerKey}ms/key)`);
    
    return keys;
}

/**
 * Serialize key data for transfer (convert Uint8Array to regular arrays).
 */
function serializeKey(key) {
    return {
        keyId: key.keyId,
        publicKey: Array.from(key.publicKey),
        privateKey: Array.from(key.privateKey),
        signature: key.signature ? Array.from(key.signature) : undefined,
        timestamp: key.timestamp
    };
}

/**
 * Serialize array of keys for transfer.
 */
function serializeKeys(keys) {
    const serialized = new Array(keys.length);
    for (let i = 0; i < keys.length; i++) {
        serialized[i] = serializeKey(keys[i]);
    }
    return serialized;
}

/**
 * Handle incoming messages from main thread.
 */
self.onmessage = (e) => {
    const { type, requestId, passphrase, identityPrivateKey, startId, count, keyId } = e.data;
    
    logInfo(`Received task: ${type}${requestId ? ` (requestId: ${requestId})` : ''}`);
    const taskStartTime = performance.now();
    
    try {
        switch (type) {
            case 'generateSignedPreKey': {
                if (!passphrase || !identityPrivateKey || keyId === undefined) {
                    throw new Error('Missing required parameters for generateSignedPreKey');
                }
                
                const privateKeyArray = new Uint8Array(identityPrivateKey);
                const key = generateSignedPreKey(passphrase, privateKeyArray, keyId);
                
                self.postMessage({
                    type: 'signedPreKey',
                    requestId,
                    key: serializeKey(key)
                });
                break;
            }
            
            case 'generateOneTimePreKeys': {
                if (!passphrase || startId === undefined || !count) {
                    throw new Error('Missing required parameters for generateOneTimePreKeys');
                }
                
                const keys = generateOneTimePreKeys(passphrase, startId, count);
                
                self.postMessage({
                    type: 'oneTimePreKeys',
                    requestId,
                    keys: serializeKeys(keys)
                });
                break;
            }
            
            case 'generateAllPreKeys': {
                // Combined operation for registration - generates both signed and one-time keys
                if (!passphrase || !identityPrivateKey) {
                    throw new Error('Missing required parameters for generateAllPreKeys');
                }
                
                const signedKeyId = keyId || 1;
                const otpStartId = startId || 1;
                const otpCount = count || 10;
                
                logInfo('Starting combined pre-key generation...');
                
                const privateKeyArray = new Uint8Array(identityPrivateKey);
                const signedKey = generateSignedPreKey(passphrase, privateKeyArray, signedKeyId);
                const oneTimeKeys = generateOneTimePreKeys(passphrase, otpStartId, otpCount);
                
                const totalElapsed = (performance.now() - taskStartTime).toFixed(2);
                logSuccess(`All pre-keys generated in ${totalElapsed}ms`);
                
                self.postMessage({
                    type: 'allPreKeys',
                    requestId,
                    signedKey: serializeKey(signedKey),
                    oneTimeKeys: serializeKeys(oneTimeKeys)
                });
                break;
            }
            
            case 'ping': {
                // Health check / keep-alive
                logInfo('Ping received, worker is alive');
                self.postMessage({ type: 'pong', requestId });
                break;
            }
            
            default: {
                logWarn(`Unknown message type: ${type}`);
                self.postMessage({
                    type: 'error',
                    requestId,
                    error: `Unknown message type: ${type}`
                });
            }
        }
        
        const totalElapsed = (performance.now() - taskStartTime).toFixed(2);
        logSuccess(`Task ${type} completed in ${totalElapsed}ms`);
        
    } catch (error) {
        logError(`Task ${type} failed:`, error.message);
        self.postMessage({
            type: 'error',
            requestId,
            error: error.message,
            stack: error.stack
        });
    }
};

// Log worker initialization
logInfo('Worker initialized and ready');