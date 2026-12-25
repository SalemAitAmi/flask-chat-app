/**
 * Everything a client must produce at registration (ARCHITECTURE.md §3.1).
 * Returns the identity (kept in memory / seed cached) and the public payload.
 * @module crypto/identity/registration
 */
import { generatePassphraseSalt, deriveIdentity, identityPublicRecord } from './identity.js';
import { buildPreKeyUpload, PREKEY_POLICY } from './prekeys.js';
import { bytesToBase64 } from '../primitives/encoding.js';

export const FIRST_SIGNED_PREKEY_ID = 1;
export const FIRST_ONE_TIME_PREKEY_ID = 1;

export function buildRegistrationMaterial(passphrase) {
  const salt = generatePassphraseSalt();
  const identity = deriveIdentity(passphrase, salt);
  const preKeys = buildPreKeyUpload(identity, {
    signedKeyId: FIRST_SIGNED_PREKEY_ID,
    oneTimeStart: FIRST_ONE_TIME_PREKEY_ID,
    oneTimeCount: PREKEY_POLICY.INITIAL_ONE_TIME
  });
  return {
    identity,
    payload: { passphrase_salt: bytesToBase64(salt), ...identityPublicRecord(identity), ...preKeys }
  };
}