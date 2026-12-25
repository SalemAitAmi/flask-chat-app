import { describe, it, expect } from 'vitest';
import { deriveIdentity, identityFromSeed, identityPublicRecord, identityMatchesRecord, generatePassphraseSalt } from '@crypto/identity/identity.js';
import { bytesToHex } from '@crypto/primitives/encoding.js';

describe('identity derivation', () => {
  const salt = generatePassphraseSalt();
  const id = deriveIdentity('passphrase-one', salt);

  it('derives distinct DH and signing keys from one seed', () => {
    expect(bytesToHex(id.dh.privateKey)).not.toBe(bytesToHex(id.sig.privateKey));
    expect(bytesToHex(id.dh.privateKey)).not.toBe(bytesToHex(id.seed));
    expect(id.preKeyRoot.length).toBe(32);
  });
  it('is reproducible from the same passphrase/salt and from the seed alone', () => {
    const again = deriveIdentity('passphrase-one', salt);
    expect(identityPublicRecord(again)).toEqual(identityPublicRecord(id));
    expect(identityPublicRecord(identityFromSeed(id.seed))).toEqual(identityPublicRecord(id));
  });
  it('a wrong passphrase fails the directory check (login validation)', () => {
    const record = identityPublicRecord(id);
    expect(identityMatchesRecord(id, record)).toBe(true);
    expect(identityMatchesRecord(deriveIdentity('passphrase-two', salt), record)).toBe(false);
    expect(identityMatchesRecord(id, { identity_key: record.identity_key })).toBe(false);
  });
  it('enforces the minimum passphrase length', () => {
    expect(() => deriveIdentity('short', salt)).toThrow(TypeError);
  });
});