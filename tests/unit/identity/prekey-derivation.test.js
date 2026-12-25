import { describe, it, expect } from 'vitest';
import { identityFromSeed } from '@crypto/identity/identity.js';
import { derivePreKey, PREKEY_TYPES } from '@crypto/identity/prekeys.js';
import { randomBytes } from '@crypto/primitives/random.js';
import { bytesToHex } from '@crypto/primitives/encoding.js';

describe('pre-key derivation (deterministic, recoverable)', () => {
  const seed = randomBytes(32);
  const id = identityFromSeed(seed);

  it('is a pure function of (seed, type, id)', () => {
    const a = derivePreKey(id, PREKEY_TYPES.ONE_TIME, 7);
    const b = derivePreKey(identityFromSeed(seed), PREKEY_TYPES.ONE_TIME, 7);
    expect(bytesToHex(a.privateKey)).toBe(bytesToHex(b.privateKey));
    expect(a.type).toBe('otpk'); expect(a.keyId).toBe(7);
  });
  it('separates ids and types', () => {
    const keys = [derivePreKey(id, 'spk', 1), derivePreKey(id, 'otpk', 1), derivePreKey(id, 'otpk', 2)].map(k => bytesToHex(k.publicKey));
    expect(new Set(keys).size).toBe(3);
  });
  it('never equals the identity DH key', () => {
    expect(bytesToHex(derivePreKey(id, 'spk', 1).publicKey)).not.toBe(bytesToHex(id.dh.publicKey));
  });
  it('rejects bad types and ids', () => {
    expect(() => derivePreKey(id, 'nope', 1)).toThrow(TypeError);
    expect(() => derivePreKey(id, 'spk', -1)).toThrow(TypeError);
    expect(() => derivePreKey(id, 'spk', 1.5)).toThrow(TypeError);
  });
});