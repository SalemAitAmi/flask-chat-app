/**
 * Web Worker for background pre-key generation.
 * @module crypto/prekey-worker
 */

import { pbkdf2 } from '@noble/hashes/pbkdf2';
import { sha512 } from '@noble/hashes/sha512';
import { randomBytes } from '@noble/hashes/utils';
import { x25519 } from '@noble/curves/ed25519';
import * as ed25519 from '@noble/ed25519';

ed25519.etc.sha512Sync = (...m) => sha512(ed25519.etc.concatBytes(...m));

const DOMAIN_SIGNED = 'E2E_SIGNED_PREKEY_v1';
const DOMAIN_ONETIME = 'E2E_ONETIME_PREKEY_v1';
const PBKDF2_ITERATIONS = 100_000;

const P = '🔐 [PreKeyWorker]';
const log = (...a) => console.log(`%c${P}`, 'color: #9333ea; font-weight: bold', ...a);
const logOk = (...a) => console.log(`%c${P} ✓`, 'color: #22c55e; font-weight: bold', ...a);
const logErr = (...a) => console.error(`%c${P} ✗`, 'color: #ef4444; font-weight: bold', ...a);
const logWarn = (...a) => console.warn(`%c${P} ⚠`, 'color: #f59e0b; font-weight: bold', ...a);

function generatePreKeyPair(passphrase, domain, keyId) {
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

function generateSignedPreKey(passphrase, identityPrivateKey, keyId) {
    const t0 = performance.now();
    log(`Generating signed pre-key (keyId: ${keyId})...`);
    const pair = generatePreKeyPair(passphrase, DOMAIN_SIGNED, keyId);

    const keyIdBytes = new Uint8Array(4);
    new DataView(keyIdBytes.buffer).setUint32(0, keyId, false);
    const tsBytes = new Uint8Array(8);
    new DataView(tsBytes.buffer).setBigUint64(0, BigInt(pair.timestamp), false);

    const payload = new Uint8Array(keyIdBytes.length + pair.publicKey.length + tsBytes.length);
    payload.set(keyIdBytes);
    payload.set(pair.publicKey, keyIdBytes.length);
    payload.set(tsBytes, keyIdBytes.length + pair.publicKey.length);

    logOk(`Signed pre-key generated in ${(performance.now() - t0).toFixed(2)}ms`);
    return { keyId, publicKey: pair.publicKey, privateKey: pair.privateKey, signature: ed25519.sign(payload, identityPrivateKey), timestamp: pair.timestamp };
}

function generateOneTimePreKeys(passphrase, startId, count) {
    const t0 = performance.now();
    log(`Generating ${count} one-time pre-keys (startId: ${startId})...`);
    const keys = new Array(count);
    for (let i = 0; i < count; i++) {
        const pair = generatePreKeyPair(passphrase, DOMAIN_ONETIME, startId + i);
        keys[i] = { keyId: startId + i, publicKey: pair.publicKey, privateKey: pair.privateKey, timestamp: pair.timestamp };
        if (count >= 5 && (i + 1) % 5 === 0) log(`Progress: ${i + 1}/${count} keys`);
    }
    const elapsed = (performance.now() - t0).toFixed(2);
    logOk(`Generated ${count} one-time pre-keys in ${elapsed}ms (avg: ${(parseFloat(elapsed) / count).toFixed(2)}ms/key)`);
    return keys;
}

function serializeKey(k) {
    return { keyId: k.keyId, publicKey: Array.from(k.publicKey), privateKey: Array.from(k.privateKey), signature: k.signature ? Array.from(k.signature) : undefined, timestamp: k.timestamp };
}

function serializeKeys(keys) { return keys.map(serializeKey); }

self.onmessage = (e) => {
    const { type, requestId, passphrase, identityPrivateKey, startId, count, keyId } = e.data;
    log(`Received task: ${type}${requestId ? ` (id: ${requestId})` : ''}`);
    const t0 = performance.now();

    try {
        switch (type) {
            case 'generateSignedPreKey': {
                if (!passphrase || !identityPrivateKey || keyId === undefined) throw new Error('Missing params for generateSignedPreKey');
                const key = generateSignedPreKey(passphrase, new Uint8Array(identityPrivateKey), keyId);
                self.postMessage({ type: 'signedPreKey', requestId, key: serializeKey(key) });
                break;
            }
            case 'generateOneTimePreKeys': {
                if (!passphrase || startId === undefined || !count) throw new Error('Missing params for generateOneTimePreKeys');
                self.postMessage({ type: 'oneTimePreKeys', requestId, keys: serializeKeys(generateOneTimePreKeys(passphrase, startId, count)) });
                break;
            }
            case 'generateAllPreKeys': {
                if (!passphrase || !identityPrivateKey) throw new Error('Missing params for generateAllPreKeys');
                log('Starting combined pre-key generation...');
                const pk = new Uint8Array(identityPrivateKey);
                const signedKey = generateSignedPreKey(passphrase, pk, keyId || 1);
                const oneTimeKeys = generateOneTimePreKeys(passphrase, startId || 1, count || 10);
                logOk(`All pre-keys generated in ${(performance.now() - t0).toFixed(2)}ms`);
                self.postMessage({ type: 'allPreKeys', requestId, signedKey: serializeKey(signedKey), oneTimeKeys: serializeKeys(oneTimeKeys) });
                break;
            }
            case 'ping':
                log('Ping received, worker alive');
                self.postMessage({ type: 'pong', requestId });
                break;
            default:
                logWarn(`Unknown message type: ${type}`);
                self.postMessage({ type: 'error', requestId, error: `Unknown message type: ${type}` });
        }
        logOk(`Task ${type} completed in ${(performance.now() - t0).toFixed(2)}ms`);
    } catch (error) {
        logErr(`Task ${type} failed:`, error.message);
        self.postMessage({ type: 'error', requestId, error: error.message, stack: error.stack });
    }
};

log('Worker initialized and ready');