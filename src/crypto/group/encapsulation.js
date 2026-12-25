/**
 * Path-secret derivation and public-key encapsulation (TBGDH-PROTOCOL.md §5).
 *
 *   path_secret[i+1]   = HKDF(path_secret[i], "PathSecret")
 *   node key pair      = X25519(HKDF(path_secret[i], "NodeSecret"))
 *   encap(pub, s, ctx) = eph ← random; k = HKDF(X25519(eph, pub), "Encap", ctx); AEAD(k, s, aad=ctx)
 * @module crypto/group/encapsulation
 */
import { dhKeyPair, dhShared } from '../primitives/keys.js';
import { derive } from '../primitives/kdf.js';
import { seal, open } from '../primitives/aead.js';
import { randomBytes } from '../primitives/random.js';
import { bytesToHex, hexToBytes, bytesToBase64, base64ToBytes, HEX32 } from '../primitives/encoding.js';
import { LABELS } from './constants.js';
import { CommitError } from '../errors.js';

export function nextPathSecret(secret) { return derive(secret, LABELS.PATH); }
export function nodeKeyPairFromSecret(secret) { return dhKeyPair(derive(secret, LABELS.NODE)); }
export function encapContext(groupId, epoch, target) { return `${groupId}:${epoch}:${target}`; }

export function encapsulate(recipientPublicKey, secret, context) {
  const eph = dhKeyPair(randomBytes(32));
  const key = derive(dhShared(eph.privateKey, recipientPublicKey), LABELS.ENCAP, context);
  const { nonce, ciphertext } = seal(key, secret, context);
  return { eph: bytesToHex(eph.publicKey), nonce: bytesToBase64(nonce), ct: bytesToBase64(ciphertext) };
}

export function decapsulate(recipientPrivateKey, encap, context) {
  if (!encap || !HEX32.test(encap.eph ?? '') || typeof encap.nonce !== 'string' || typeof encap.ct !== 'string') {
    throw new CommitError('malformed encapsulation');
  }
  const key = derive(dhShared(recipientPrivateKey, hexToBytes(encap.eph)), LABELS.ENCAP, context);
  return open(key, base64ToBytes(encap.nonce), base64ToBytes(encap.ct), context);
}