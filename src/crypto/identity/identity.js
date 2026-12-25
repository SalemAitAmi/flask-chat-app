/**
 * Identity = everything derived from (passphrase, salt). See KEY-LIFECYCLE.md §1.
 *
 *   seed        = PBKDF2(passphrase, salt)
 *   dh          = X25519(HKDF(seed, "IdentityDH"))     published as identity_key
 *   sig         = Ed25519(HKDF(seed, "IdentitySig"))   published as signing_key
 *   preKeyRoot  = HKDF(seed, "PreKeyRoot")             never leaves the client
 * @module crypto/identity/identity
 */
import { stretchPassphrase, derive } from '../primitives/kdf.js';
import { dhKeyPair, signingKeyPair } from '../primitives/keys.js';
import { randomBytes } from '../primitives/random.js';
import { bytesToHex, toBytes, HEX32 } from '../primitives/encoding.js';

export const PASSPHRASE_SALT_LENGTH = 32;
export const MIN_PASSPHRASE_LENGTH = 8;

export function generatePassphraseSalt() { return randomBytes(PASSPHRASE_SALT_LENGTH); }

export function deriveIdentitySeed(passphrase, salt) {
  if (typeof passphrase !== 'string' || passphrase.length < MIN_PASSPHRASE_LENGTH) {
    throw new TypeError(`passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters`);
  }
  return stretchPassphrase(passphrase, toBytes(salt, 'salt'));
}

export function identityFromSeed(seed) {
  if (!(seed instanceof Uint8Array) || seed.length !== 32) throw new TypeError('seed must be 32 bytes');
  return Object.freeze({
    seed,
    dh: dhKeyPair(derive(seed, 'IdentityDH')),
    sig: signingKeyPair(derive(seed, 'IdentitySig')),
    preKeyRoot: derive(seed, 'PreKeyRoot')
  });
}

export function deriveIdentity(passphrase, salt) {
  return identityFromSeed(deriveIdentitySeed(passphrase, salt));
}

/** The public record the server stores and other users fetch (TOFU). */
export function identityPublicRecord(identity) {
  return { identity_key: bytesToHex(identity.dh.publicKey), signing_key: bytesToHex(identity.sig.publicKey) };
}

export function isValidIdentityRecord(record) {
  return !!record && HEX32.test(record.identity_key ?? '') && HEX32.test(record.signing_key ?? '');
}

/** Login validation: the server's record is the verifier for the passphrase. */
export function identityMatchesRecord(identity, record) {
  if (!isValidIdentityRecord(record)) return false;
  const mine = identityPublicRecord(identity);
  return mine.identity_key === record.identity_key && mine.signing_key === record.signing_key;
}