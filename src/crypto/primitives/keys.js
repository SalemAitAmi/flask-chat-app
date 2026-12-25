/**
 * Asymmetric primitives: X25519 (agreement) and Ed25519 (signatures).
 * Seeds are 32 bytes and always come from `kdf.derive` or `random`.
 * @module crypto/primitives/keys
 */
import { x25519, ed25519 } from '@noble/curves/ed25519';

export function dhKeyPair(seed) {
  const privateKey = new Uint8Array(seed);
  return { publicKey: x25519.getPublicKey(privateKey), privateKey };
}

export function dhShared(privateKey, publicKey) {
  return x25519.getSharedSecret(privateKey, publicKey);
}

export function signingKeyPair(seed) {
  const privateKey = new Uint8Array(seed);
  return { publicKey: ed25519.getPublicKey(privateKey), privateKey };
}

export function sign(privateKey, message) { return ed25519.sign(message, privateKey); }

export function verify(publicKey, message, signature) {
  try { return ed25519.verify(signature, message, publicKey); } catch { return false; }
}