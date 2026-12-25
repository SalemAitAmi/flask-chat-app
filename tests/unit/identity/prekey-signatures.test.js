import { describe, it, expect } from 'vitest';
import { identityFromSeed, identityPublicRecord } from '@crypto/identity/identity.js';
import { publishPreKey, verifyPreKeyRecord, buildPreKeyUpload, PREKEY_TYPES } from '@crypto/identity/prekeys.js';
import { randomBytes } from '@crypto/primitives/random.js';

describe('pre-key signatures', () => {
  const id = identityFromSeed(randomBytes(32));
  const signingKey = identityPublicRecord(id).signing_key;

  it('published records verify against the signing key', () => {
    const spk = publishPreKey(id, PREKEY_TYPES.SIGNED, 3);
    expect(verifyPreKeyRecord(signingKey, PREKEY_TYPES.SIGNED, spk)).toBe(true);
    const otpk = publishPreKey(id, PREKEY_TYPES.ONE_TIME, 9);
    expect(verifyPreKeyRecord(signingKey, PREKEY_TYPES.ONE_TIME, otpk)).toBe(true);
  });
  it('binds type, id and public key', () => {
    const spk = publishPreKey(id, PREKEY_TYPES.SIGNED, 3);
    expect(verifyPreKeyRecord(signingKey, PREKEY_TYPES.ONE_TIME, spk)).toBe(false);
    expect(verifyPreKeyRecord(signingKey, PREKEY_TYPES.SIGNED, { ...spk, key_id: 4 })).toBe(false);
    expect(verifyPreKeyRecord(signingKey, PREKEY_TYPES.SIGNED, { ...spk, public_key: 'ab'.repeat(32) })).toBe(false);
    const other = identityPublicRecord(identityFromSeed(randomBytes(32))).signing_key;
    expect(verifyPreKeyRecord(other, PREKEY_TYPES.SIGNED, spk)).toBe(false);
  });
  it('rejects malformed records without throwing', () => {
    expect(verifyPreKeyRecord(signingKey, 'spk', null)).toBe(false);
    expect(verifyPreKeyRecord(signingKey, 'spk', { key_id: 1, public_key: 'zz', signature: 'zz' })).toBe(false);
  });
  it('buildPreKeyUpload produces the requested parts', () => {
    const up = buildPreKeyUpload(id, { signedKeyId: 2, oneTimeStart: 10, oneTimeCount: 3 });
    expect(up.signed_pre_key.key_id).toBe(2);
    expect(up.one_time_pre_keys.map(k => k.key_id)).toEqual([10, 11, 12]);
    expect(buildPreKeyUpload(id, { oneTimeStart: 1, oneTimeCount: 0 })).toEqual({});
  });
});