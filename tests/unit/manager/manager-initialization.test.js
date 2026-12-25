import { describe, it, expect, beforeEach } from 'vitest';
import { createCryptoManager } from '@crypto/manager/crypto-manager.js';
import { buildRegistrationMaterial } from '@crypto/identity/registration.js';
import * as keystore from '@crypto/keystore/keystore.js';
import { createFakeServer } from '../../helpers/unit/fake-server.js';

const never = async () => { throw new Error('should not prompt'); };

describe('CryptoManager initialization and unlock', () => {
  let server;
  beforeEach(async () => {
    await keystore._deleteDatabase();
    sessionStorage.clear();
    server = createFakeServer();
    const { payload } = buildRegistrationMaterial('alice-passphrase');
    await server.clientFor('alice').register({ username: 'alice', password: 'pw', ...payload });
  });
  const manager = () => createCryptoManager({ api: server.clientFor('alice'), worker: null });

  it('refuses empty usernames', async () => {
    expect(await manager().initialize('', async () => 'p')).toBe(false);
  });

  it('prompts until the passphrase matches, then unlocks this tab without prompting', async () => {
    const attempts = ['wrong-passphrase', 'alice-passphrase'];
    const prompts = [];
    expect(await manager().initialize('alice', async (o) => { prompts.push(o); return attempts.shift(); })).toBe(true);
    expect(prompts).toEqual([{ retry: false }, { retry: true }]);
    expect(await manager().initialize('alice', never)).toBe(true);           // page reload: session unlock
  });

  it('after logout, the login password unwraps the cached seed; a wrong password falls back to the prompt', async () => {
    const m = manager();
    expect(await m.initialize('alice', async () => 'alice-passphrase', { password: 'pw' })).toBe(true);
    await m.signOut();
    expect(await manager().initialize('alice', never)).toBe(false);          // no session, no password → would prompt
    sessionStorage.clear();
    expect(await manager().initialize('alice', never, { password: 'pw' })).toBe(true);
    await keystore.closeSessions('alice');
    let prompted = 0;
    expect(await manager().initialize('alice', async () => { prompted++; return 'alice-passphrase'; }, { password: 'other' })).toBe(true);
    expect(prompted).toBe(1);
  });

  it('forgetDevice removes every cached copy', async () => {
    const m = manager();
    await m.initialize('alice', async () => 'alice-passphrase', { password: 'pw' });
    await m.signOut({ forgetDevice: true });
    expect((await keystore._allRecordsForTests()).filter(r => r.id.startsWith('alice:'))).toEqual([]);
    let prompted = 0;
    expect(await manager().initialize('alice', async () => { prompted++; return 'alice-passphrase'; }, { password: 'pw' })).toBe(true);
    expect(prompted).toBe(1);
  });

  it('never persists the passphrase, the password or an unwrapped seed', async () => {
    await manager().initialize('alice', async () => 'alice-passphrase', { password: 'pw-secret' });
    const json = JSON.stringify(await keystore._allRecordsForTests());
    expect(json).not.toContain('alice-passphrase');
    expect(json).not.toContain('pw-secret');
    expect((await keystore._allRecordsForTests()).every(r => !('seed' in r))).toBe(true);
  });

  it('returns false when the user cancels the prompt', async () => {
    expect(await manager().initialize('alice', async () => null)).toBe(false);
  });

  it('adoptIdentity makes a freshly registered user ready without PBKDF2 of the passphrase', async () => {
    const { identity, payload } = buildRegistrationMaterial('carol-passphrase');
    await server.clientFor('carol').register({ username: 'carol', password: 'pw', ...payload });
    const m = createCryptoManager({ api: server.clientFor('carol'), worker: null });
    await m.adoptIdentity('carol', identity, { password: 'pw' });
    expect(m.isInitialized()).toBe(true);
    expect(m.getPublicRecord()).toEqual({ identity_key: payload.identity_key, signing_key: payload.signing_key });
    expect(await keystore.hasPasswordWrappedSeed('carol')).toBe(true);
  });
});