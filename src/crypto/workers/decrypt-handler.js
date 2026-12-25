/**
 * Pure request handler for the batch-decrypt worker. Importable in tests and
 * reused on the main thread; the worker file is a thin shell around it.
 * @module crypto/workers/decrypt-handler
 */
import { openGroupMessage } from '../group/group-envelope.js';
import { hexToBytes } from '../primitives/encoding.js';

export function openEnvelopeWith(keyMaterial, chatId, envelope) {
  const env = typeof envelope === 'string' ? JSON.parse(envelope) : envelope;
  return openGroupMessage({
    envelope: env, expectedGroupId: String(chatId),
    getEpochSecret: (e) => (keyMaterial.epochSecrets[e] ? hexToBytes(keyMaterial.epochSecrets[e]) : null),
    getSigningKey: (u) => keyMaterial.signingKeys[u] ?? null
  });
}

/** @returns {Array<{plaintext: string|null, error: string|null, code: string|null}>} */
export function decryptBatch(keyMaterial, chatId, messages) {
  return messages.map((m) => {
    try { return { plaintext: openEnvelopeWith(keyMaterial, chatId, m.envelope), error: null, code: null }; }
    catch (e) { return { plaintext: null, error: e.message, code: e.code ?? 'ERROR' }; }
  });
}

export function handleDecryptRequest(req) {
  const { type, requestId } = req;
  if (type === 'ping') return { type: 'pong', requestId };
  if (type === 'decryptBatch') {
    return { type: 'decryptResult', requestId, results: decryptBatch(req.keyMaterial, req.chatId, req.messages) };
  }
  return { type: 'error', requestId, error: `Unknown request type: ${type}` };
}