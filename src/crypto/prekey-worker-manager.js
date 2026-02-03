/**
 * Manager for pre-key generation Web Worker.
 * @module crypto/prekey-worker-manager
 */

import { bytesToHex, PREKEY_CONFIG } from './utils.js';
import { storePreKeysLocally } from './storage.js';

const P = '🔑 [PreKeyManager]';
const log = (...a) => console.log(`%c${P}`, 'color: #3b82f6; font-weight: bold', ...a);
const logOk = (...a) => console.log(`%c${P} ✓`, 'color: #22c55e; font-weight: bold', ...a);
const logErr = (...a) => console.error(`%c${P} ✗`, 'color: #ef4444; font-weight: bold', ...a);
const logWarn = (...a) => console.warn(`%c${P} ⚠`, 'color: #f59e0b; font-weight: bold', ...a);

class PreKeyWorkerManager {
  constructor() {
    this.worker = null;
    this.pending = new Map();
    this.nextId = 0;
    this.isInitialized = false;
    this.initPromise = null;
  }

  async initialize() {
    if (this.initPromise) return this.initPromise;
    if (this.isInitialized && this.worker) { log('Already initialized'); return true; }
    this.initPromise = this._doInit();
    try { return await this.initPromise; }
    finally { this.initPromise = null; }
  }

  async _doInit() {
    try {
      log('Initializing pre-key worker...');
      this.worker = new Worker(new URL('./prekey-worker.js', import.meta.url), { type: 'module' });
      this.worker.onmessage = (e) => this._onMsg(e);
      this.worker.onerror = (e) => {
        logErr('Worker error:', e.message);
        for (const [, { reject }] of this.pending) reject(new Error(e.message));
        this.pending.clear();
      };
      await this._send('ping', {}, 10000);
      this.isInitialized = true;
      logOk('Pre-key worker ready');
      return true;
    } catch (e) {
      logErr('Init failed:', e);
      this.worker = null;
      this.isInitialized = false;
      return false;
    }
  }

  _onMsg(e) {
    const { type, requestId, error, ...data } = e.data;
    if (type === 'error') {
      const p = this.pending.get(requestId);
      if (p) { p.reject(new Error(error)); this.pending.delete(requestId); }
      return;
    }
    const p = this.pending.get(requestId);
    if (p) { p.resolve({ type, ...data }); this.pending.delete(requestId); }
    else if (requestId !== undefined) logWarn(`Response for unknown request: ${requestId}`);
  }

  _send(type, data, timeout = 300000) {
    return new Promise((resolve, reject) => {
      if (!this.worker) { reject(new Error('Worker not initialized')); return; }
      const requestId = ++this.nextId;
      const tid = setTimeout(() => {
        this.pending.delete(requestId);
        reject(new Error(`Worker request ${type} timed out`));
      }, timeout);
      this.pending.set(requestId, {
        resolve: (r) => { clearTimeout(tid); resolve(r); },
        reject: (e) => { clearTimeout(tid); reject(e); }
      });
      this.worker.postMessage({ type, requestId, ...data });
    });
  }

  async ensureReady() {
    if (!this.isInitialized || !this.worker) {
      if (!(await this.initialize())) throw new Error('Failed to initialize pre-key worker');
    }
  }

  async generateSignedPreKey(passphrase, identityPrivateKey, keyId) {
    await this.ensureReady();
    log(`Requesting signed pre-key (keyId: ${keyId})...`);
    const resp = await this._send('generateSignedPreKey', {
      passphrase, identityPrivateKey: Array.from(identityPrivateKey), keyId
    });
    const key = {
      keyId: resp.key.keyId, publicKey: new Uint8Array(resp.key.publicKey),
      privateKey: new Uint8Array(resp.key.privateKey), signature: new Uint8Array(resp.key.signature),
      timestamp: resp.key.timestamp
    };
    logOk(`Signed pre-key received (keyId: ${key.keyId})`);
    return key;
  }

  async generateOneTimePreKeys(passphrase, startId, count) {
    await this.ensureReady();
    log(`Requesting ${count} one-time pre-keys (startId: ${startId})...`);
    const resp = await this._send('generateOneTimePreKeys', { passphrase, startId, count });
    const keys = resp.keys.map(k => ({
      keyId: k.keyId, publicKey: new Uint8Array(k.publicKey),
      privateKey: new Uint8Array(k.privateKey), timestamp: k.timestamp
    }));
    logOk(`Received ${keys.length} one-time pre-keys`);
    return keys;
  }

  async generateAllPreKeys(passphrase, identityPrivateKey, signedKeyId = 1, otpStartId = 1, otpCount = PREKEY_CONFIG.INITIAL_ONETIME_KEYS) {
    await this.ensureReady();
    log('Requesting all pre-keys...');
    const resp = await this._send('generateAllPreKeys', {
      passphrase, identityPrivateKey: Array.from(identityPrivateKey),
      keyId: signedKeyId, startId: otpStartId, count: otpCount
    });
    const signedKey = {
      keyId: resp.signedKey.keyId, publicKey: new Uint8Array(resp.signedKey.publicKey),
      privateKey: new Uint8Array(resp.signedKey.privateKey),
      signature: new Uint8Array(resp.signedKey.signature), timestamp: resp.signedKey.timestamp
    };
    const oneTimeKeys = resp.oneTimeKeys.map(k => ({
      keyId: k.keyId, publicKey: new Uint8Array(k.publicKey),
      privateKey: new Uint8Array(k.privateKey), timestamp: k.timestamp
    }));
    logOk(`All pre-keys received: 1 signed + ${oneTimeKeys.length} one-time`);
    return { signedKey, oneTimeKeys };
  }

  async generateAndStorePreKeys(passphrase, identityPrivateKey) {
    const { signedKey, oneTimeKeys } = await this.generateAllPreKeys(passphrase, identityPrivateKey);
    await storePreKeysLocally(signedKey, oneTimeKeys, bytesToHex);
    logOk('Pre-key private portions stored in IndexedDB');
    return {
      signed_pre_key: {
        key_id: signedKey.keyId, public_key: bytesToHex(signedKey.publicKey),
        signature: bytesToHex(signedKey.signature), timestamp: signedKey.timestamp
      },
      one_time_pre_keys: oneTimeKeys.map(k => ({
        key_id: k.keyId, public_key: bytesToHex(k.publicKey)
      }))
    };
  }

  isReady() { return this.isInitialized && this.worker !== null; }

  terminate() {
    if (this.worker) {
      log('Terminating...');
      this.worker.terminate();
      this.worker = null;
      this.isInitialized = false;
      this.initPromise = null;
      for (const [, { reject }] of this.pending) reject(new Error('Terminated'));
      this.pending.clear();
      logOk('Terminated');
    }
  }
}

export const preKeyWorkerManager = new PreKeyWorkerManager();