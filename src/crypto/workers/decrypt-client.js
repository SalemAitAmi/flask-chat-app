/**
 * Main-thread client for decrypt.worker.js.
 * @module crypto/workers/decrypt-client
 */
import { WorkerClient } from './worker-client.js';

export function createDecryptWorkerClient(createWorker) {
  const client = new WorkerClient('decrypt', createWorker ?? (() =>
    new Worker(new URL('./decrypt.worker.js', import.meta.url), { type: 'module' })));
  /** @returns {Promise<Array<{plaintext: string|null, error: string|null}>>} */
  client.decryptBatch = async (keyMaterial, chatId, messages) => {
    const resp = await client.request('decryptBatch', { keyMaterial, chatId: String(chatId), messages }, 120000);
    return resp.results;
  };
  return client;
}

export const decryptWorker = createDecryptWorkerClient();