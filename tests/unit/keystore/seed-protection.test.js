import { describe, it, expect, beforeEach } from 'vitest';
import * as ks from '@crypto/keystore/keystore.js';
import { randomBytes } from '@crypto/primitives/random.js';
import { bytesToHex } from '@crypto/primitives/encoding.js';

describe('keystore: seed protection', () => {
  beforeEach(async () => { await ks._deleteDatabase(); sessionStorage.clear(); });

  it('password-wrapped seed opens only with the right password and user', async () => {
    const seed = randomBytes(32);
    await ks.storePasswordWrappedSeed('alice', seed, 'login-pw');
    expect(await ks.hasPasswordWrappedSeed('alice')).toBe(true);
    expect(await ks.unwrapPasswordWrappedSeed('alice', 'login-pw')).toEqual(seed);
    expect(await ks.unwrapPasswordWrappedSeed('alice', 'wrong-pw')).toBeNull();
    expect(await ks.unwrapPasswordWrappedSeed('bob', 'login-pw')).toBeNull();
  });

  it('never stores the seed or the password in the clear', async () => {
    const seed = randomBytes(32);
    await ks.storePasswordWrappedSeed('alice', seed, 'login-pw');
    await ks.openSession('alice', seed);
    const records = await ks._allRecordsForTests();
    const json = JSON.stringify(records);
    expect(json).not.toContain(bytesToHex(seed));
    expect(json).not.toContain('login-pw');
    expect(records.every(r => !('seed' in r))).toBe(true);
    expect(sessionStorage.getItem('e2e_unlock:alice')).not.toContain(bytesToHex(seed));
  });

  it('session unlock works only while this tab holds the unlock key', async () => {
    const seed = randomBytes(32);
    await ks.openSession('alice', seed);
    expect(await ks.loadSessionSeed('alice')).toEqual(seed);
    const saved = sessionStorage.getItem('e2e_unlock:alice');
    sessionStorage.clear();                                  // another tab / tab closed
    expect(await ks.loadSessionSeed('alice')).toBeNull();
    sessionStorage.setItem('e2e_unlock:alice', saved);       // same tab again
    expect(await ks.loadSessionSeed('alice')).toEqual(seed);
  });

  it('re-opening a session in the same tab replaces its previous record', async () => {
    await ks.openSession('alice', randomBytes(32));
    await ks.openSession('alice', randomBytes(32));
    const ids = (await ks._allRecordsForTests()).map(r => r.id).filter(i => i.startsWith('alice:seed-session:'));
    expect(ids.length).toBe(1);
  });

  it('closeSessions removes every session copy of that user only', async () => {
    const seed = randomBytes(32);
    await ks.openSession('alice', seed);
    sessionStorage.clear();
    await ks.openSession('alice', seed);                     // second tab
    await ks.openSession('bob', randomBytes(32));
    await ks.storePasswordWrappedSeed('alice', seed, 'pw');
    await ks.closeSessions('alice');
    const ids = (await ks._allRecordsForTests()).map(r => r.id);
    expect(ids.filter(i => i.startsWith('alice:seed-session:'))).toEqual([]);
    expect(ids).toContain('alice:seed-password');
    expect(ids.some(i => i.startsWith('bob:seed-session:'))).toBe(true);
    expect(await ks.loadSessionSeed('alice')).toBeNull();
  });

  it('clearUserData forgets everything about one user', async () => {
    const seed = randomBytes(32);
    await ks.storePasswordWrappedSeed('alice', seed, 'pw');
    await ks.openSession('alice', seed);
    await ks.storePasswordWrappedSeed('bob', randomBytes(32), 'pw2');
    await ks.clearUserData('alice');
    const ids = (await ks._allRecordsForTests()).map(r => r.id);
    expect(ids.filter(i => i.startsWith('alice:'))).toEqual([]);
    expect(ids).toContain('bob:seed-password');
    expect(sessionStorage.getItem('e2e_unlock:alice')).toBeNull();
  });

  it('purgeLegacyStorage removes plaintext seeds written by older versions', async () => {
    await ks._putRawForTests({ id: 'alice:identity-seed', seed: 'ab'.repeat(32) });
    await ks.storePasswordWrappedSeed('alice', randomBytes(32), 'pw');
    await ks.purgeLegacyStorage();
    const ids = (await ks._allRecordsForTests()).map(r => r.id);
    expect(ids).not.toContain('alice:identity-seed');
    expect(ids).toContain('alice:seed-password');
  });

  it('validates inputs', async () => {
    await expect(ks.storePasswordWrappedSeed('alice', new Uint8Array(16), 'pw')).rejects.toThrow(TypeError);
    await expect(ks.openSession('', randomBytes(32))).rejects.toThrow();
    await expect(ks.storePasswordWrappedSeed('alice', randomBytes(32), '')).rejects.toThrow(TypeError);
  });

  it('session user marker is independent of key material', () => {
    ks.setSessionUser('alice');
    expect(ks.getSessionUser()).toBe('alice');
    ks.clearSessionUser();
    expect(ks.getSessionUser()).toBeNull();
  });
});