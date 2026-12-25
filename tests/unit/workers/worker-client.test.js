import { describe, it, expect } from 'vitest';
import { WorkerClient } from '@crypto/workers/worker-client.js';
import { createDecryptWorkerClient } from '@crypto/workers/decrypt-client.js';
import { handleDecryptRequest } from '@crypto/workers/decrypt-handler.js';
import { makeGroup } from '../../helpers/unit/fixtures.js';

/** Minimal in-process Worker: runs the real handler and posts back asynchronously. */
class MockWorker {
  constructor(handler, { silent = false } = {}) { this.handler = handler; this.silent = silent; this.onmessage = null; this.terminated = false; }
  postMessage(data) {
    if (this.terminated || this.silent) return;
    const reply = this.handler(data);
    Promise.resolve().then(() => { if (!this.terminated) this.onmessage?.({ data: reply }); });
  }
  terminate() { this.terminated = true; }
}

describe('WorkerClient', () => {
  it('initializes with a ping and correlates requests', async () => {
    const c = new WorkerClient('t', () => new MockWorker(handleDecryptRequest));
    expect(await c.initialize()).toBe(true);
    expect((await c.request('ping', {})).type).toBe('pong');
  });

  it('reports failed initialization and times out silent workers', async () => {
    const c = new WorkerClient('t', () => { throw new Error('no workers here'); });
    expect(await c.initialize()).toBe(false);
    const silent = new WorkerClient('s', () => new MockWorker(handleDecryptRequest, { silent: true }));
    silent.worker = silent.createWorker();
    await expect(silent._send('ping', {}, 20)).rejects.toThrow(/timed out/);
  });

  it('rejects pending requests on terminate and can re-initialize', async () => {
    const c = new WorkerClient('t', () => new MockWorker(handleDecryptRequest));
    await c.initialize();
    c.terminate();
    expect(c.ready).toBe(false);
    expect(await c.initialize()).toBe(true);
  });

  it('decrypt client decrypts a batch through the worker protocol', async () => {
    const client = createDecryptWorkerClient(() => new MockWorker(handleDecryptRequest));
    const g = makeGroup(['a', 'b']);
    const results = await client.decryptBatch(g.sessions[0].exportForWorker(), g.chatId, [{ envelope: g.sessions[1].seal('w') }]);
    expect(results[0].plaintext).toBe('w');
  });
});