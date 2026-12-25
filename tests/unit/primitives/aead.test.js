import { describe, it, expect } from 'vitest';
import { seal, open, AEAD } from '@crypto/primitives/aead.js';
import { AeadError } from '@crypto/errors.js';
import { randomBytes } from '@crypto/primitives/random.js';
import { utf8ToBytes } from '@crypto/primitives/encoding.js';

describe('primitives/aead', () => {
  const key = randomBytes(32);
  const pt = utf8ToBytes('hello');
  it('seals and opens with matching AAD', () => {
    const { nonce, ciphertext } = seal(key, pt, 'ctx');
    expect(nonce.length).toBe(AEAD.nonceLength);
    expect(ciphertext.length).toBe(pt.length + AEAD.tagLength);
    expect(open(key, nonce, ciphertext, 'ctx')).toEqual(pt);
  });
  it('rejects wrong AAD, wrong key and tampering with AeadError', () => {
    const { nonce, ciphertext } = seal(key, pt, 'ctx');
    expect(() => open(key, nonce, ciphertext, 'other')).toThrow(AeadError);
    expect(() => open(randomBytes(32), nonce, ciphertext, 'ctx')).toThrow(AeadError);
    const tampered = ciphertext.slice(); tampered[0] ^= 1;
    expect(() => open(key, nonce, tampered, 'ctx')).toThrow(AeadError);
  });
  it('uses a fresh nonce per call', () => {
    expect(seal(key, pt, 'c').nonce).not.toEqual(seal(key, pt, 'c').nonce);
  });
});