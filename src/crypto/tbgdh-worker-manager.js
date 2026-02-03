/**
 * Manager for TBGDH tree computation Web Worker.
 * @module crypto/tbgdh-worker-manager
 */

const P = '🌳 [TBGDHManager]';
const log = (...a) => console.log(`%c${P}`, 'color: #a855f7; font-weight: bold', ...a);
const logOk = (...a) => console.log(`%c${P} ✓`, 'color: #22c55e; font-weight: bold', ...a);
const logErr = (...a) => console.error(`%c${P} ✗`, 'color: #ef4444; font-weight: bold', ...a);

class TBGDHWorkerManager {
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
      log('Initializing TBGDH worker...');
      this.worker = new Worker(
        new URL('./tbgdh-worker.js', import.meta.url),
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
      logOk('TBGDH worker ready');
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

  _send(type, data, timeout = 120000) {
    return new Promise((resolve, reject) => {
      if (!this.worker) { reject(new Error('Worker not initialized')); return; }
      const requestId = ++this.nextId;
      const tid = setTimeout(() => {
        this.pending.delete(requestId);
        reject(new Error('TBGDH operation timed out'));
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
      if (!(await this.initialize())) throw new Error('TBGDH worker unavailable');
    }
  }

  /**
   * Compute a batch of DH shared secrets for tree nodes.
   * @param {Array} operations - [{privateKey, publicKey, nodeId, info}]
   * @returns {Promise<Array>} [{nodeId, sharedSecret, derivedKey, publicKey, error}]
   */
  async computeDHBatch(operations) {
    await this.ensureReady();
    const serialized = operations.map(op => ({
      nodeId: op.nodeId,
      privateKey: Array.from(op.privateKey),
      publicKey: Array.from(op.publicKey),
      info: op.info
    }));
    const resp = await this._send('computeDHBatch', { operations: serialized });
    return resp.results;
  }

  /**
   * Compute proxy branch DH for an offline member.
   * @param {string} memberId
   * @param {Uint8Array} initiatorPrivate
   * @param {Object} memberPreKeys - {signedPreKey, oneTimePreKey, identityKey}
   * @returns {Promise<Object>}
   */
  async computeProxyBranch(memberId, initiatorPrivate, memberPreKeys) {
    await this.ensureReady();
    const resp = await this._send('computeProxyBranch', {
      memberId,
      initiatorPrivate: Array.from(initiatorPrivate),
      signedPreKey: memberPreKeys.signedPreKey ? Array.from(memberPreKeys.signedPreKey) : null,
      oneTimePreKey: memberPreKeys.oneTimePreKey ? Array.from(memberPreKeys.oneTimePreKey) : null,
      identityKey: memberPreKeys.identityKey ? Array.from(memberPreKeys.identityKey) : null
    });
    return resp.result;
  }

  /**
   * Derive group key from tree root DH.
   * @param {Uint8Array} privateKey
   * @param {Uint8Array} publicKey
   * @returns {Promise<{groupKey: Uint8Array, rootPublic: Uint8Array}>}
   */
  async deriveGroupKey(privateKey, publicKey) {
    await this.ensureReady();
    const resp = await this._send('deriveGroupKey', {
      privateKey: Array.from(privateKey),
      publicKey: Array.from(publicKey)
    });
    return {
      groupKey: new Uint8Array(resp.groupKey),
      rootPublic: new Uint8Array(resp.rootPublic)
    };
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

export const tbgdhWorkerManager = new TBGDHWorkerManager();