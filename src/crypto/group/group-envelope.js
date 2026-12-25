/**
 * Message wire format for every conversation (TBGDH-PROTOCOL.md §8).
 *
 *   mk       = HKDF(epochSecret_e, "GroupMessage", "<groupId>:<e>:<sender>:<counter>")
 *   envelope = { v, kind:"tbgdh", groupId, epoch, sender, counter, nonce, ciphertext, signature }
 *   AAD      = "<groupId>:<e>:<sender>:<counter>"
 *   sig      = Ed25519(sender.sig, "GroupMessageSig|groupId|epoch|sender|counter|nonce|ciphertext")
 * @module crypto/group/group-envelope
 */
import { derive } from '../primitives/kdf.js';
import { seal, open } from '../primitives/aead.js';
import { sign, verify } from '../primitives/keys.js';
import { utf8ToBytes, bytesToBase64, base64ToBytes, bytesToHex, hexToBytes, HEX64, HEX32 } from '../primitives/encoding.js';
import { PROTOCOL_VERSION, ENVELOPE_KIND, LABELS } from './constants.js';
import { EnvelopeError } from '../errors.js';

const context = (g, e, s, c) => `${g}:${e}:${s}:${c}`;
const sigPayload = (env) => utf8ToBytes(`${LABELS.MSG_SIG}|${env.groupId}|${env.epoch}|${env.sender}|${env.counter}|${env.nonce}|${env.ciphertext}`);

export function deriveGroupMessageKey(epochSecret, groupId, epoch, sender, counter) {
  return derive(epochSecret, LABELS.MESSAGE, context(groupId, epoch, sender, counter));
}

export function sealGroupMessage({ epochSecret, signingPrivateKey, groupId, epoch, sender, counter, plaintext }) {
  const key = deriveGroupMessageKey(epochSecret, groupId, epoch, sender, counter);
  const { nonce, ciphertext } = seal(key, utf8ToBytes(plaintext), context(groupId, epoch, sender, counter));
  const env = { v: PROTOCOL_VERSION, kind: ENVELOPE_KIND, groupId: String(groupId), epoch, sender, counter,
                nonce: bytesToBase64(nonce), ciphertext: bytesToBase64(ciphertext) };
  env.signature = bytesToHex(sign(signingPrivateKey, sigPayload(env)));
  return env;
}

export function validateGroupEnvelope(env, expectedGroupId) {
  if (!env || env.v !== PROTOCOL_VERSION || env.kind !== ENVELOPE_KIND) throw new EnvelopeError('not a v2 tbgdh envelope');
  if (env.groupId !== String(expectedGroupId)) throw new EnvelopeError('envelope belongs to another conversation');
  if (!Number.isInteger(env.epoch) || env.epoch < 0 || !Number.isInteger(env.counter) || env.counter < 0) throw new EnvelopeError('malformed envelope');
  if (typeof env.sender !== 'string' || typeof env.nonce !== 'string' || typeof env.ciphertext !== 'string') throw new EnvelopeError('malformed envelope');
  if (!HEX64.test(env.signature ?? '')) throw new EnvelopeError('missing message signature');
}

/**
 * @param {object} o
 * @param {(epoch:number)=>Uint8Array|null} o.getEpochSecret
 * @param {(username:string)=>string|null} o.getSigningKey   hex Ed25519 key
 */
export function openGroupMessage({ envelope, expectedGroupId, getEpochSecret, getSigningKey }) {
  validateGroupEnvelope(envelope, expectedGroupId);
  const signingKey = getSigningKey(envelope.sender);
  if (!signingKey || !HEX32.test(signingKey)) throw new EnvelopeError(`unknown sender ${envelope.sender}`);
  if (!verify(hexToBytes(signingKey), sigPayload(envelope), hexToBytes(envelope.signature))) throw new EnvelopeError('invalid message signature');
  const epochSecret = getEpochSecret(envelope.epoch);
  if (!epochSecret) throw new EnvelopeError(`no key for epoch ${envelope.epoch}`, 'EPOCH_UNAVAILABLE');
  const key = deriveGroupMessageKey(epochSecret, envelope.groupId, envelope.epoch, envelope.sender, envelope.counter);
  const pt = open(key, base64ToBytes(envelope.nonce), base64ToBytes(envelope.ciphertext),
                  context(envelope.groupId, envelope.epoch, envelope.sender, envelope.counter));
  return new TextDecoder().decode(pt);
}