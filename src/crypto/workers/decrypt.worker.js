/**
 * Web Worker shell: batch decryption off the main thread.
 * @module crypto/workers/decrypt.worker
 */
import { handleDecryptRequest } from './decrypt-handler.js';

self.onmessage = (e) => {
  try {
    self.postMessage(handleDecryptRequest(e.data));
  } catch (err) {
    self.postMessage({ type: 'error', requestId: e.data?.requestId, error: err.message });
  }
};