import { describe, it, expect } from 'vitest';
import { buildRegistrationMaterial } from '@crypto/identity/registration.js';
import { verifyPreKeyRecord, PREKEY_POLICY } from '@crypto/identity/prekeys.js';
import { deriveIdentity, identityPublicRecord } from '@crypto/identity/identity.js';
import { base64ToBytes } from '@crypto/primitives/encoding.js';

describe('registration material', () => {
  const { identity, payload } = buildRegistrationMaterial('register-me-please');

  it('contains only public data plus the salt', () => {
    expect(Object.keys(payload).sort()).toEqual(['identity_key', 'one_time_pre_keys', 'passphrase_salt', 'signed_pre_key', 'signing_key']);
    expect(JSON.stringify(payload)).not.toContain('privateKey');
    expect(base64ToBytes(payload.passphrase_salt).length).toBe(32);
  });
  it('uploads a verifiable SPK and the initial OTPK batch', () => {
    expect(verifyPreKeyRecord(payload.signing_key, 'spk', payload.signed_pre_key)).toBe(true);
    expect(payload.one_time_pre_keys.length).toBe(PREKEY_POLICY.INITIAL_ONE_TIME);
    expect(payload.one_time_pre_keys.every(k => verifyPreKeyRecord(payload.signing_key, 'otpk', k))).toBe(true);
  });
  it('can be re-derived later from the passphrase and the uploaded salt', () => {
    const again = deriveIdentity('register-me-please', base64ToBytes(payload.passphrase_salt));
    expect(identityPublicRecord(again)).toEqual(identityPublicRecord(identity));
  });
});