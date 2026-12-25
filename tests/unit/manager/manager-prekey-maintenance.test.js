import { describe, it, expect, beforeEach } from 'vitest';
import { createCryptoManager } from '@crypto/manager/crypto-manager.js';
import { buildRegistrationMaterial } from '@crypto/identity/registration.js';
import { PREKEY_POLICY, verifyPreKeyRecord } from '@crypto/identity/prekeys.js';
import * as keystore from '@crypto/keystore/keystore.js';
import { createFakeServer } from '../../helpers/unit/fake-server.js';

describe('CryptoManager pre-key maintenance', () => {
  let server, m;
  beforeEach(async () => {
    await keystore._deleteDatabase();
    server = createFakeServer();
    const { identity, payload } = buildRegistrationMaterial('alice-passphrase');
    await server.clientFor('alice').register({ username: 'alice', password: 'pw', ...payload });
    m = createCryptoManager({ api: server.clientFor('alice'), worker: null });
    await m.adoptIdentity('alice', identity);
  });

  it('does nothing when the SPK is fresh and OTPKs are plentiful', async () => {
    const r = await m.maintainPreKeys();
    expect(r).toEqual({ signedPreKeyId: 1, rotated: false, replenished: false });
    expect(server.users.get('alice').oneTimePreKeys.length).toBe(PREKEY_POLICY.INITIAL_ONE_TIME);
  });

  it('replenishes OTPKs with fresh ids when the unclaimed count is low', async () => {
    const u = server.users.get('alice');
    u.oneTimePreKeys.forEach((k, i) => { if (i < PREKEY_POLICY.INITIAL_ONE_TIME - 2) k.claimed_by = 'bob'; });
    const r = await m.maintainPreKeys();
    expect(r.replenished).toBe(true);
    expect(u.oneTimePreKeys.length).toBe(PREKEY_POLICY.INITIAL_ONE_TIME + PREKEY_POLICY.REPLENISH_BATCH);
    expect(new Set(u.oneTimePreKeys.map(k => k.key_id)).size).toBe(u.oneTimePreKeys.length);
    expect(u.oneTimePreKeys.every(k => verifyPreKeyRecord(u.signing_key, 'otpk', k))).toBe(true);
  });

  it('rotates the signed pre-key when it is older than the policy', async () => {
    const u = server.users.get('alice');
    u.signedPreKeys[0].created_at -= PREKEY_POLICY.SPK_ROTATION_MS / 1000 + 60;
    const r = await m.maintainPreKeys();
    expect(r).toMatchObject({ rotated: true, signedPreKeyId: 2 });
    expect(u.signedPreKeys.map(k => k.key_id)).toEqual([1, 2]);
  });
});