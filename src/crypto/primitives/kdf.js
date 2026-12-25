/**
 * Key derivation: passphrase stretching (PBKDF2) and labelled HKDF.
 * Every derived key in the scheme goes through `derive` with a unique label,
 * so all contexts are domain-separated (docs/KEY-LIFECYCLE.md §1).
 * @module crypto/primitives/kdf
 */
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import { sha512 } from '@noble/hashes/sha512';
import { pbkdf2 } from '@noble/hashes/pbkdf2';
import { utf8ToBytes, concatBytes } from './encoding.js';

export const KDF_DOMAIN = 'E2E-v2';
export const PASSPHRASE_KDF = Object.freeze({
  algorithm: 'PBKDF2-HMAC-SHA512',
  iterations: 100_000,
  outputLength: 32
});
const EMPTY = new Uint8Array(0);

/** passphrase + salt → 32-byte identity seed. The only slow operation in the scheme. */
export function stretchPassphrase(passphrase, salt) {
  if (typeof passphrase !== 'string' || passphrase.length === 0) throw new TypeError('passphrase must be a non-empty string');
  if (!(salt instanceof Uint8Array) || salt.length < 16) throw new TypeError('salt must be at least 16 bytes');
  return pbkdf2(sha512, utf8ToBytes(passphrase), salt, { c: PASSPHRASE_KDF.iterations, dkLen: PASSPHRASE_KDF.outputLength });
}

/** HKDF-SHA256 with info = "E2E-v2|<label>|<context>". */
export function derive(ikm, label, context = '', length = 32, salt = EMPTY) {
  if (typeof label !== 'string' || !label) throw new TypeError('label required');
  const ctx = typeof context === 'string' ? utf8ToBytes(context) : context;
  return hkdf(sha256, ikm, salt, concatBytes(utf8ToBytes(`${KDF_DOMAIN}|${label}|`), ctx), length);
}

export function hash(data) { return sha256(data); }