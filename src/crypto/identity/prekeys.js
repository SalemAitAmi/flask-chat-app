/**
 * Pre-keys are DETERMINISTIC functions of the identity seed (KEY-LIFECYCLE.md §1):
 *   spk(id)  = X25519(HKDF(preKeyRoot, "SignedPreKey",  id))
 *   otpk(id) = X25519(HKDF(preKeyRoot, "OneTimePreKey", id))
 * so they are recoverable on any device and never need to be stored.
 * Both kinds are Ed25519-signed by the identity signing key; consumers must
 * verify with `verifyPreKeyRecord` before use (CRYPTOGRAPHY.md §3.3-3.4).
 * @module crypto/identity/prekeys
 */
import { derive } from '../primitives/kdf.js';
import { dhKeyPair, sign, verify } from '../primitives/keys.js';
import { bytesToHex, hexToBytes, utf8ToBytes, concatBytes, HEX32, HEX64 } from '../primitives/encoding.js';

export const PREKEY_TYPES = Object.freeze({ SIGNED: 'spk', ONE_TIME: 'otpk' });

export const PREKEY_POLICY = Object.freeze({
  INITIAL_ONE_TIME: 20,                 // uploaded at registration
  REPLENISH_BELOW: 8,                   // upload a new batch when unclaimed count drops below
  REPLENISH_BATCH: 20,
  SPK_ROTATION_MS: 7 * 24 * 60 * 60 * 1000
});

const LABEL = { [PREKEY_TYPES.SIGNED]: 'SignedPreKey', [PREKEY_TYPES.ONE_TIME]: 'OneTimePreKey' };

export function derivePreKey(identity, type, keyId) {
  if (!LABEL[type]) throw new TypeError(`unknown pre-key type ${type}`);
  if (!Number.isInteger(keyId) || keyId < 0) throw new TypeError('keyId must be a non-negative integer');
  return { type, keyId, ...dhKeyPair(derive(identity.preKeyRoot, LABEL[type], String(keyId))) };
}

export function preKeySignaturePayload(type, keyId, publicKey) {
  return concatBytes(utf8ToBytes(`PreKey-v2|${type}|${keyId}|`), publicKey);
}

/** Public record as uploaded to / returned by the server. */
export function publishPreKey(identity, type, keyId) {
  const pk = derivePreKey(identity, type, keyId);
  return {
    key_id: keyId,
    public_key: bytesToHex(pk.publicKey),
    signature: bytesToHex(sign(identity.sig.privateKey, preKeySignaturePayload(type, keyId, pk.publicKey)))
  };
}

export function verifyPreKeyRecord(signingKeyHex, type, record) {
  if (!record || !Number.isInteger(record.key_id) || !HEX32.test(record.public_key ?? '') ||
      !HEX64.test(record.signature ?? '') || !HEX32.test(signingKeyHex ?? '')) return false;
  return verify(hexToBytes(signingKeyHex), preKeySignaturePayload(type, record.key_id, hexToBytes(record.public_key)),
    hexToBytes(record.signature));
}

/** Payload for POST /api/e2e/prekeys (either part may be omitted). */
export function buildPreKeyUpload(identity, { signedKeyId = null, oneTimeStart = null, oneTimeCount = 0 } = {}) {
  const out = {};
  if (signedKeyId !== null) out.signed_pre_key = publishPreKey(identity, PREKEY_TYPES.SIGNED, signedKeyId);
  if (oneTimeStart !== null && oneTimeCount > 0) {
    out.one_time_pre_keys = Array.from({ length: oneTimeCount }, (_, i) =>
      publishPreKey(identity, PREKEY_TYPES.ONE_TIME, oneTimeStart + i));
  }
  return out;
}