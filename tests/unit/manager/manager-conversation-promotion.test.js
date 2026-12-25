import { describe, it, expect, beforeEach } from 'vitest';
import { createCryptoManager } from '@crypto/manager/crypto-manager.js';
import { buildRegistrationMaterial } from '@crypto/identity/registration.js';
import * as keystore from '@crypto/keystore/keystore.js';
import { createFakeServer } from '../../helpers/unit/fake-server.js';

async function makeUser(server, username) {
  const { identity, payload } = buildRegistrationMaterial(`${username}-passphrase`);
  await server.clientFor(username).register({ username, password: 'pw', ...payload });
  const m = createCryptoManager({ api: server.clientFor(username), worker: null });
  await m.adoptIdentity(username, identity);
  return m;
}
const send = (server, m, chatId, text) => server.clientFor(m.getUsername()).sendMessage(chatId, m.seal(chatId, text));
const readAll = async (m, chatId) => {
  const { chat } = await m.loadChat(chatId);
  return (await m.openBatch(chatId, chat.messages)).map(r => r.plaintext ?? `[${r.code}]`);
};

describe('promotion (direct → group) and demotion (group → direct)', () => {
  let server, alice, bob, carol, dave;
  beforeEach(async () => {
    await keystore._deleteDatabase();
    sessionStorage.clear();
    server = createFakeServer();
    [alice, bob, carol, dave] = await Promise.all(['alice', 'bob', 'carol', 'dave'].map(u => makeUser(server, u)));
  });

  it('full lifecycle with history boundaries', async () => {
    const chatId = await alice.createChat(['bob']);
    expect(alice.getConversation(chatId).kind).toBe('direct');
    await send(server, alice, chatId, 'just us');
    await bob.loadChat(chatId);
    await send(server, bob, chatId, 'agreed');

    // Promotion by the creator: carol does not see the DM.
    const promoted = await alice.addMember(chatId, 'carol');
    expect(promoted.kind).toBe('group');
    expect(server.chats.get(chatId).participants.length).toBe(3);
    await send(server, alice, chatId, 'welcome carol');
    expect(await readAll(carol, chatId)).toEqual(['[EPOCH_UNAVAILABLE]', '[EPOCH_UNAVAILABLE]', 'welcome carol']);
    expect(await readAll(bob, chatId)).toEqual(['just us', 'agreed', 'welcome carol']);

    // Bob is not the creator.
    await expect(bob.addMember(chatId, 'dave')).rejects.toMatchObject({ code: 'NOT_CREATOR' });

    // Demotion by the creator.
    const demoted = await alice.removeMember(chatId, 'carol');
    expect(demoted.kind).toBe('direct');
    expect((await bob.handleEpochEvent(chatId)).kind).toBe('direct');
    await expect(carol.loadChat(chatId)).rejects.toMatchObject({ code: 'FORBIDDEN' });
    await expect(alice.removeMember(chatId, 'bob')).rejects.toThrow(/at least 2 members/);

    // Re-promotion starts a new boundary: dave sees nothing before he joined.
    await alice.addMember(chatId, 'dave');
    await send(server, alice, chatId, 'hi dave');
    const daveView = await readAll(dave, chatId);
    expect(daveView.slice(0, -1).every(t => t === '[EPOCH_UNAVAILABLE]')).toBe(true);
    expect(daveView[daveView.length - 1]).toBe('hi dave');
  });

  it('a newly created group (not a promotion) is readable by later additions back to epoch 0', async () => {
    const chatId = await alice.createChat(['bob', 'carol']);
    await send(server, alice, chatId, 'group start');
    await alice.addMember(chatId, 'dave');
    expect(await readAll(dave, chatId)).toEqual(['group start']);
  });
});