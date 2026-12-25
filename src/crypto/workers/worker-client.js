/**
 * Generic request/response client for a Web Worker (requestId correlation,
 * timeouts, lazy init, ping handshake). Workers are an optimisation only:
 * every caller has a main-thread fallback.
 * @module crypto/workers/worker-client
 */
export class WorkerClient {
  constructor(name, createWorker) {
    this.name = name;
    this.createWorker = createWorker;
    this.worker = null;
    this.pending = new Map();
    this.nextId = 0;
    this.ready = false;
    this.initPromise = null;
  }

  async initialize() {
    if (this.ready && this.worker) return true;
    if (this.initPromise) return this.initPromise;
    this.initPromise = this._init().finally(() => { this.initPromise = null; });
    return this.initPromise;
  }

  async _init() {
    try {
      this.worker = this.createWorker();
      this.worker.onmessage = (e) => this._onMessage(e.data);
      this.worker.onerror = (e) => this._failAll(new Error(e?.message || `${this.name} worker error`));
      await this._send('ping', {}, 5000);
      this.ready = true;
      return true;
    } catch (e) {
      console.warn(`[${this.name}] worker unavailable:`, e?.message);
      this.worker = null;
      this.ready = false;
      return false;
    }
  }

  _onMessage(msg) {
    const p = this.pending.get(msg?.requestId);
    if (!p) return;
    this.pending.delete(msg.requestId);
    if (msg.type === 'error') p.reject(new Error(msg.error));
    else p.resolve(msg);
  }

  _failAll(err) {
    for (const [, p] of this.pending) p.reject(err);
    this.pending.clear();
  }

  _send(type, data, timeout = 60000) {
    return new Promise((resolve, reject) => {
      if (!this.worker) { reject(new Error(`${this.name} worker not initialized`)); return; }
      const requestId = ++this.nextId;
      const tid = setTimeout(() => { this.pending.delete(requestId); reject(new Error(`${this.name}: ${type} timed out`)); }, timeout);
      this.pending.set(requestId, {
        resolve: (r) => { clearTimeout(tid); resolve(r); },
        reject: (e) => { clearTimeout(tid); reject(e); }
      });
      this.worker.postMessage({ type, requestId, ...data });
    });
  }

  async request(type, data, timeout) {
    if (!this.ready && !(await this.initialize())) throw new Error(`${this.name} worker unavailable`);
    return this._send(type, data, timeout);
  }

  terminate() {
    if (this.worker) { try { this.worker.terminate(); } catch { /* ignore */ } }
    this.worker = null;
    this.ready = false;
    this._failAll(new Error(`${this.name} worker terminated`));
  }
}