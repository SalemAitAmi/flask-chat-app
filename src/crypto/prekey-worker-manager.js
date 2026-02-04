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

const u8 = (a) => new Uint8Array(a);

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
    if (this.isInitialized && this.worker) return true;
    this.initPromise = this._doInit();
    try { return await this.initPromise; } finally { this.initPromise = null; }
  }

  async _doInit() {
    try {
      log('Initializing...');
      this.worker = new Worker(new URL('./prekey-worker.js', import.meta.url), { type: 'module' });
      this.worker.onmessage = (e) => this._onMsg(e);
      this.worker.onerror = (e) => {
        logErr('Worker error:', e.message);
        for (const [, { reject }] of this.pending) reject(new Error(e.message));
        this.pending.clear();
      };
      await this._send('ping', {}, 10000);
      this.isInitialized = true;
      logOk('Ready');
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
    const p = this.pending.get(requestId);
    if (type === 'error' && p) { p.reject(new Error(error)); this.pending.delete(requestId); return; }
    if (p) { p.resolve({ type, ...data }); this.pending.delete(requestId); }
    else if (requestId !== undefined) logWarn(`Unknown request: ${requestId}`);
  }

  _send(type, data, timeout = 300000) {
    return new Promise((resolve, reject) => {
      if (!this.worker) { reject(new Error('Worker not initialized')); return; }
      const requestId = ++this.nextId;
      const tid = setTimeout(() => { this.pending.delete(requestId); reject(new Error(`${type} timed out`)); }, timeout);
      this.pending.set(requestId, {
        resolve: (r) => { clearTimeout(tid); resolve(r); },
        reject: (e) => { clearTimeout(tid); reject(e); }
      });
      this.worker.postMessage({ type, requestId, ...data });
    });
  }

  async ensureReady() {
    if (!this.isInitialized || !this.worker) {
      if (!(await this.initialize())) throw new Error('Worker init failed');
    }
  }

  async generateSignedPreKey(passphrase, identityPrivateKey, keyId) {
    await this.ensureReady();
    const r = await this._send('generateSignedPreKey', { passphrase, identityPrivateKey: Array.from(identityPrivateKey), keyId });
    return { keyId: r.key.keyId, publicKey: u8(r.key.publicKey), privateKey: u8(r.key.privateKey), signature: u8(r.key.signature), timestamp: r.key.timestamp };
  }

  async generateOneTimePreKeys(passphrase, startId, count) {
    await this.ensureReady();
    const r = await this._send('generateOneTimePreKeys', { passphrase, startId, count });
    return r.keys.map(k => ({ keyId: k.keyId, publicKey: u8(k.publicKey), privateKey: u8(k.privateKey), timestamp: k.timestamp }));
  }

  async generateAllPreKeys(passphrase, identityPrivateKey, signedKeyId = 1, otpStartId = 1, otpCount = PREKEY_CONFIG.INITIAL_ONETIME_KEYS) {
    await this.ensureReady();
    const r = await this._send('generateAllPreKeys', { passphrase, identityPrivateKey: Array.from(identityPrivateKey), keyId: signedKeyId, startId: otpStartId, count: otpCount });
    return {
      signedKey: { keyId: r.signedKey.keyId, publicKey: u8(r.signedKey.publicKey), privateKey: u8(r.signedKey.privateKey), signature: u8(r.signedKey.signature), timestamp: r.signedKey.timestamp },
      oneTimeKeys: r.oneTimeKeys.map(k => ({ keyId: k.keyId, publicKey: u8(k.publicKey), privateKey: u8(k.privateKey), timestamp: k.timestamp }))
    };
  }

  async generateAndStorePreKeys(passphrase, identityPrivateKey, username) {
    if (!username) throw new Error('Username required');
    const { signedKey, oneTimeKeys } = await this.generateAllPreKeys(passphrase, identityPrivateKey);
    await storePreKeysLocally(signedKey, oneTimeKeys, bytesToHex, username);
    logOk('Stored in IndexedDB');
    return {
      signed_pre_key: { key_id: signedKey.keyId, public_key: bytesToHex(signedKey.publicKey), signature: bytesToHex(signedKey.signature), timestamp: signedKey.timestamp },
      one_time_pre_keys: oneTimeKeys.map(k => ({ key_id: k.keyId, public_key: bytesToHex(k.publicKey) }))
    };
  }

  isReady() { return this.isInitialized && this.worker !== null; }

  terminate() {
    if (!this.worker) return;
    this.worker.terminate();
    this.worker = null;
    this.isInitialized = false;
    this.initPromise = null;
    for (const [, { reject }] of this.pending) reject(new Error('Terminated'));
    this.pending.clear();
  }
}

export const preKeyWorkerManager = new PreKeyWorkerManager();