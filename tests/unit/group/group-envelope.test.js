import { describe, it, expect } from 'vitest';
import { sealGroupMessage, openGroupMessage } from '@crypto/group/group-envelope.js';
import { signingKeyPair } from '@crypto/primitives/keys.js';
import { randomBytes } from '@crypto/primitives/random.js';
import { bytesToHex } from '@crypto/primitives/encoding.js';
import { EnvelopeError, AeadError } from '@crypto/errors.js';

describe('group envelope', () => {
  const secret = randomBytes(32);
  const alice = signingKeyPair(randomBytes(32));
  const keys = { alice: bytesToHex(alice.publicKey) };
  const ctx = { expectedGroupId: '5', getEpochSecret: (e) => (e === 2 ? secret : null), getSigningKey: (u) => keys[u] ?? null };
  const env = sealGroupMessage({ epochSecret: secret, signingPrivateKey: alice.privateKey, groupId: '5', epoch: 2, sender: 'alice', counter: 0, plaintext: 'hey' });

  it('round-trips', () => { expect(openGroupMessage({ envelope: env, ...ctx })).toBe('hey'); });
  it('rejects forged sender (signature bound to sender)', () => {
    expect(() => openGroupMessage({ envelope: { ...env, sender: 'bob' }, ...ctx })).toThrow(/unknown sender/);
    keys.bob = keys.alice;
    expect(() => openGroupMessage({ envelope: { ...env, sender: 'bob' }, ...ctx })).toThrow(/invalid message signature/);
  });
  it('rejects tampered ciphertext and unknown epochs', () => {
    expect(() => openGroupMessage({ envelope: { ...env, ciphertext: env.ciphertext.slice(0, -4) + 'AAAA' }, ...ctx })).toThrow(EnvelopeError);
    expect(() => openGroupMessage({ envelope: { ...env, signature: 'aa'.repeat(64) }, ...ctx })).toThrow(/invalid message signature/);
    const e3 = sealGroupMessage({ epochSecret: secret, signingPrivateKey: alice.privateKey, groupId: '5', epoch: 3, sender: 'alice', counter: 0, plaintext: 'x' });
    expect(() => openGroupMessage({ envelope: e3, ...ctx })).toThrow(/no key for epoch 3/);
  });
  it('rejects envelopes for another group', () => {
    expect(() => openGroupMessage({ envelope: env, ...ctx, expectedGroupId: '6' })).toThrow(EnvelopeError);
  });
  it('AAD binds counter', () => {
    expect(() => openGroupMessage({ envelope: { ...env, counter: 1, signature: env.signature }, ...ctx })).toThrow(EnvelopeError);
  });
  it('AEAD error surfaces when key material is wrong', () => {
    expect(() => openGroupMessage({ envelope: env, ...ctx, getEpochSecret: () => randomBytes(32) })).toThrow(AeadError);
  });
});