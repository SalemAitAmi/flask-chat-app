import { describe, it, expect } from 'vitest';
import { dhKeyPair, dhShared, signingKeyPair, sign, verify } from '@crypto/primitives/keys.js';
import { randomBytes } from '@crypto/primitives/random.js';
import { utf8ToBytes } from '@crypto/primitives/encoding.js';

describe('primitives/keys', () => {
  it('X25519 agreement is symmetric', () => {
    const a = dhKeyPair(randomBytes(32)), b = dhKeyPair(randomBytes(32));
    expect(dhShared(a.privateKey, b.publicKey)).toEqual(dhShared(b.privateKey, a.publicKey));
  });
  it('Ed25519 signatures verify and reject tampering', () => {
    const k = signingKeyPair(randomBytes(32));
    const msg = utf8ToBytes('payload');
    const sig = sign(k.privateKey, msg);
    expect(verify(k.publicKey, msg, sig)).toBe(true);
    expect(verify(k.publicKey, utf8ToBytes('payloae'), sig)).toBe(false);
    expect(verify(signingKeyPair(randomBytes(32)).publicKey, msg, sig)).toBe(false);
    expect(verify(k.publicKey, msg, new Uint8Array(64))).toBe(false);
  });
});