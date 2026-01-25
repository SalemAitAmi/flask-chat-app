import { DirectChatCrypto } from '@crypto/direct.js';
import * as cryptoUtils from '@crypto/utils.js';
import { x25519 } from '@noble/curves/ed25519';
import { randomBytes, bytesToHex } from '@noble/hashes/utils';
import * as ed25519 from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha512';

ed25519.etc.sha512Sync = (...m) => sha512(ed25519.etc.concatBytes(...m));

export function generateTestMember(id) {
  const privateKey = randomBytes(32);
  const publicKey = x25519.getPublicKey(privateKey);
  return { id, publicKey: new Uint8Array(publicKey), privateKey: new Uint8Array(privateKey) };
}

export function generateProperPreKeyBundle(member) {
  const signingPrivateKey = ed25519.utils.randomPrivateKey();
  const signingPublicKey = ed25519.getPublicKey(signingPrivateKey);
  const signedPreKeyPrivate = randomBytes(32);
  const signedPreKeyPublic = x25519.getPublicKey(signedPreKeyPrivate);
  const oneTimePreKeyPrivate = randomBytes(32);
  const oneTimePreKeyPublic = x25519.getPublicKey(oneTimePreKeyPrivate);
  const timestamp = Date.now();
  const keyId = 1;

  const keyIdBytes = new Uint8Array(4);
  new DataView(keyIdBytes.buffer).setUint32(0, keyId, false);
  const timestampBytes = new Uint8Array(8);
  new DataView(timestampBytes.buffer).setBigUint64(0, BigInt(timestamp), false);
  const signaturePayload = new Uint8Array(keyIdBytes.length + signedPreKeyPublic.length + timestampBytes.length);
  signaturePayload.set(keyIdBytes);
  signaturePayload.set(signedPreKeyPublic, keyIdBytes.length);
  signaturePayload.set(timestampBytes, keyIdBytes.length + signedPreKeyPublic.length);
  const signature = ed25519.sign(signaturePayload, signingPrivateKey);

  return {
    bundle: {
      identity_key: bytesToHex(member.publicKey),
      signing_public_key: bytesToHex(signingPublicKey),
      signed_pre_key: { key_id: keyId, public_key: bytesToHex(signedPreKeyPublic), signature: bytesToHex(signature), timestamp },
      one_time_pre_keys: [{ key_id: 1, public_key: bytesToHex(oneTimePreKeyPublic) }]
    },
    privateKeys: {
      identity: member.privateKey,
      signing: signingPrivateKey,
      signedPreKey: new Uint8Array(signedPreKeyPrivate),
      oneTimePreKey: new Uint8Array(oneTimePreKeyPrivate)
    }
  };
}

export { DirectChatCrypto, cryptoUtils };