/**
 * Epoch secrets and the history chain (TBGDH-PROTOCOL.md §7).
 *
 *   epochSecret_e = HKDF(rootPathSecret_e, "EpochSecret", "<groupId>:<e>")
 *   history_e     = AEAD(HKDF(epochSecret_e, "HistoryKey", "<groupId>:<e>"), epochSecret_{e-1})
 * @module crypto/group/epoch
 */
import { derive } from '../primitives/kdf.js';
import { seal, open } from '../primitives/aead.js';
import { bytesToBase64, base64ToBytes } from '../primitives/encoding.js';
import { LABELS } from './constants.js';

export function epochSecretFromRoot(rootSecret, groupId, epoch) {
  return derive(rootSecret, LABELS.EPOCH, `${groupId}:${epoch}`);
}

const historyAad = (groupId, epoch) => `${groupId}:${epoch}:history`;

export function wrapHistory(epochSecret, previousEpochSecret, groupId, epoch) {
  const key = derive(epochSecret, LABELS.HISTORY, `${groupId}:${epoch}`);
  const { nonce, ciphertext } = seal(key, previousEpochSecret, historyAad(groupId, epoch));
  return { nonce: bytesToBase64(nonce), ct: bytesToBase64(ciphertext) };
}

export function unwrapHistory(epochSecret, history, groupId, epoch) {
  const key = derive(epochSecret, LABELS.HISTORY, `${groupId}:${epoch}`);
  return open(key, base64ToBytes(history.nonce), base64ToBytes(history.ct), historyAad(groupId, epoch));
}