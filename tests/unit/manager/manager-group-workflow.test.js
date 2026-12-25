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

describe('CryptoManager group workflow (over the fake server)', () => {
  let server, alice, bob, carol;
  beforeEach(async () => {
    await keystore._deleteDatabase();
    sessionStorage.clear();
    server = createFakeServer();
    [alice, bob, carol] = await Promise.all(['alice', 'bob', 'carol'].map(u => makeUser(server, u)));
  });

  it('creator bootstraps epoch 0; members join by replay and refresh their leaf', async () => {
    const chatId = await alice.createChat(['bob', 'carol']);
    const c = server.chats.get(chatId);
    expect(c.epochs.map(e => e.type)).toEqual(['create']);
    expect(server.users.get('bob').oneTimePreKeys.filter(k => k.claimed_by === 'alice').length).toBe(1);
    await send(server, alice, chatId, 'welcome');
    expect(await readAll(bob, chatId)).toEqual(['welcome']);
    expect(bob.getConversation(chatId)).toMatchObject({ kind: 'group', status: 'ready', needsLeafRefresh: false });
    expect(c.epochs.map(e => e.type)).toEqual(['create', 'update']);
    await alice.handleEpochEvent(chatId);
    await send(server, bob, chatId, 'thanks');
    expect(await readAll(alice, chatId)).toEqual(['welcome', 'thanks']);
  });

  it('the creator adds (history shared) and removes (member evicted)', async () => {
    const chatId = await alice.createChat(['bob', 'carol']);
    await send(server, alice, chatId, 'before dave');
    await carol.loadChat(chatId);
    const dave = await makeUser(server, 'dave');
    const view = await alice.addMember(chatId, 'dave');
    expect(view.members).toEqual(['alice', 'bob', 'carol', 'dave']);
    expect(await readAll(dave, chatId)).toEqual(['before dave']);
    await alice.handleEpochEvent(chatId);
    await send(server, dave, chatId, 'hello from dave');
    expect(await readAll(alice, chatId)).toEqual(['before dave', 'hello from dave']);

    const afterRemove = await alice.removeMember(chatId, 'carol');
    expect(afterRemove.members).toEqual(['alice', 'bob', 'dave']);
    const resp = await send(server, alice, chatId, 'carol cannot read this');
    const carolView = await carol.handleEpochEvent(chatId);
    expect(carolView.status).toBe('removed');
    expect(() => carol.open(chatId, resp.message.envelope)).toThrow();
    await expect(carol.loadChat(chatId)).rejects.toMatchObject({ code: 'FORBIDDEN' });
  });

  it('only the creator can add or remove; the server refuses bypass attempts', async () => {
    const chatId = await alice.createChat(['bob', 'carol']);
    await bob.loadChat(chatId);
    await makeUser(server, 'dave');
    await expect(bob.addMember(chatId, 'dave')).rejects.toMatchObject({ code: 'NOT_CREATOR' });
    await expect(bob.removeMember(chatId, 'carol')).rejects.toMatchObject({ code: 'NOT_CREATOR' });
    const epoch = server.chats.get(chatId).epochs.length;
    const raw = await server.clientFor('bob').commitEpoch(chatId, {
      body: JSON.stringify({ v: 2, groupId: String(chatId), epoch, committer: 'bob', type: 'remove', target: 'carol', leaves: [] }),
      signature: 'aa'.repeat(64)
    });
    expect(raw.status).toBe('FORBIDDEN');
  });

  it('resolves epoch conflicts by syncing and retrying', async () => {
    const chatId = await alice.createChat(['bob', 'carol']);
    await bob.loadChat(chatId);      // epoch 1
    await carol.loadChat(chatId);    // epoch 2
    await makeUser(server, 'erin');
    const view = await alice.addMember(chatId, 'erin');   // alice is at epoch 0 locally
    expect(view.epoch).toBe(3);
    expect(view.members).toContain('erin');
  });

  it('non-creators wait until the creator sets the conversation up', async () => {
    const { chat_id } = await server.clientFor('alice').createChat(['bob', 'carol']);   // no bootstrap yet
    const { conversation } = await bob.loadChat(chat_id);
    expect(conversation.status).toBe('empty');
    expect(() => bob.seal(chat_id, 'x')).toThrow(/Waiting for the conversation creator/);
    expect(server.chats.get(chat_id).epochs.length).toBe(0);
    expect((await alice.loadChat(chat_id)).conversation.status).toBe('ready');
    expect((await bob.loadChat(chat_id)).conversation.status).toBe('ready');
  });

  it('state is fully recoverable from passphrase + commit log on a new device', async () => {
    const chatId = await alice.createChat(['bob', 'carol']);
    await send(server, alice, chatId, 'persisted');
    await keystore._deleteDatabase();
    sessionStorage.clear();
    const again = createCryptoManager({ api: server.clientFor('alice'), worker: null });
    expect(await again.initialize('alice', async () => 'alice-passphrase')).toBe(true);
    expect(await readAll(again, chatId)).toEqual(['persisted']);
    expect(again.seal(chatId, 'next').counter).toBe(1);
  });
});