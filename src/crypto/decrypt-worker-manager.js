/**
 * Manager for batch decryption Web Worker.
 * @module crypto/decrypt-worker-manager
 */

const P = '🔓 [DecryptManager]';
const log = (...a) => console.log(`%c${P}`, 'color: #06b6d4; font-weight: bold', ...a);
const logOk = (...a) => console.log(`%c${P} ✓`, 'color: #22c55e; font-weight: bold', ...a);
const logErr = (...a) => console.error(`%c${P} ✗`, 'color: #ef4444; font-weight: bold', ...a);

class DecryptWorkerManager {
  constructor() {
    this.worker = null;
    this.pending = new Map();
    this.nextId = 0;
    this.ready = false;
    this.initPromise = null;
  }

  async initialize() {
    if (this.initPromise) return this.initPromise;
    if (this.ready && this.worker) return true;
    this.initPromise = this._init();
    try { return await this.initPromise; }
    finally { this.initPromise = null; }
  }

  async _init() {
    try {
      log('Initializing decrypt worker...');
      this.worker = new Worker(
        new URL('./decrypt-worker.js', import.meta.url),
        { type: 'module' }
      );
      this.worker.onmessage = (e) => this._onMessage(e);
      this.worker.onerror = (e) => {
        logErr('Worker error:', e.message);
        for (const [, { reject }] of this.pending) reject(new Error(e.message));
        this.pending.clear();
      };
      await this._send('ping', {}, 5000);
      this.ready = true;
      logOk('Decrypt worker ready');
      return true;
    } catch (e) {
      logErr('Init failed:', e);
      this.worker = null;
      this.ready = false;
      return false;
    }
  }

  _onMessage(e) {
    const { type, requestId, error, ...data } = e.data;
    if (type === 'error') {
      const p = this.pending.get(requestId);
      if (p) { p.reject(new Error(error)); this.pending.delete(requestId); }
      return;
    }
    const p = this.pending.get(requestId);
    if (p) { p.resolve({ type, ...data }); this.pending.delete(requestId); }
  }

  _send(type, data, timeout = 60000) {
    return new Promise((resolve, reject) => {
      if (!this.worker) { reject(new Error('Worker not initialized')); return; }
      const requestId = ++this.nextId;
      const tid = setTimeout(() => {
        this.pending.delete(requestId);
        reject(new Error(`Decrypt request timed out`));
      }, timeout);
      this.pending.set(requestId, {
        resolve: (r) => { clearTimeout(tid); resolve(r); },
        reject: (e) => { clearTimeout(tid); reject(e); }
      });
      this.worker.postMessage({ type, requestId, ...data });
    });
  }

  async ensureReady() {
    if (!this.ready || !this.worker) {
      if (!(await this.initialize())) throw new Error('Decrypt worker unavailable');
    }
  }

  /**
   * Decrypt a batch of direct messages.
   * @param {string} conversationId
   * @param {Array} messages - [{message: jsonString, sender, timestamp}]
   * @param {Uint8Array} masterSeed
   * @returns {Promise<Array>} [{plaintext, error}]
   */
  async decryptDirectBatch(conversationId, messages, masterSeed) {
    await this.ensureReady();
    log(`Decrypting ${messages.length} direct messages...`);
    const resp = await this._send('decryptBatch', {
      chatType: 'direct', conversationId, messages,
      keyMaterial: { masterSeed: Array.from(masterSeed) }
    });
    return resp.results;
  }

  /**
   * Decrypt a batch of group messages.
   * @param {string} conversationId
   * @param {Array} messages
   * @param {Uint8Array} messageKey - Pre-derived group message key
   * @returns {Promise<Array>} [{plaintext, error}]
   */
  async decryptGroupBatch(conversationId, messages, messageKey) {
    await this.ensureReady();
    log(`Decrypting ${messages.length} group messages...`);
    const resp = await this._send('decryptBatch', {
      chatType: 'group', conversationId, messages,
      keyMaterial: { messageKey: Array.from(messageKey) }
    });
    return resp.results;
  }

  terminate() {
    if (this.worker) {
      this.worker.terminate();
      this.worker = null;
      this.ready = false;
      for (const [, { reject }] of this.pending) reject(new Error('Terminated'));
      this.pending.clear();
    }
  }
}

export const decryptWorkerManager = new DecryptWorkerManager();