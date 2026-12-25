/**
 * AEAD = ChaCha20-Poly1305 with a random 96-bit nonce. Every ciphertext in the
 * scheme is produced by `seal` and bound to a context string via AAD.
 * @module crypto/primitives/aead
 */
import { chacha20poly1305 } from '@noble/ciphers/chacha';
import { randomBytes } from './random.js';
import { utf8ToBytes } from './encoding.js';
import { AeadError } from '../errors.js';

export const AEAD = Object.freeze({ algorithm: 'ChaCha20-Poly1305', nonceLength: 12, tagLength: 16, keyLength: 32 });

const aadBytes = (aad) => (typeof aad === 'string' ? utf8ToBytes(aad) : aad);

export function seal(key, plaintext, aad) {
  const nonce = randomBytes(AEAD.nonceLength);
  return { nonce, ciphertext: chacha20poly1305(key, nonce, aadBytes(aad)).encrypt(plaintext) };
}

export function open(key, nonce, ciphertext, aad) {
  try {
    return chacha20poly1305(key, nonce, aadBytes(aad)).decrypt(ciphertext);
  } catch {
    throw new AeadError();
  }
}