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

describe('CryptoManager direct conversations (2-member TBGDH)', () => {
  let server, alice, bob;
  beforeEach(async () => {
    await keystore._deleteDatabase();
    sessionStorage.clear();
    server = createFakeServer();
    alice = await makeUser(server, 'alice');
    bob = await makeUser(server, 'bob');
  });

  it('creates a direct chat with the caller as creator and exchanges messages', async () => {
    const chatId = await alice.createChat(['bob']);
    expect(alice.getConversation(chatId)).toMatchObject({ kind: 'direct', status: 'ready', creator: 'alice', isCreator: true });
    await send(server, alice, chatId, 'hi bob');
    const { chat, conversation } = await bob.loadChat(chatId);
    expect(conversation).toMatchObject({ kind: 'direct', status: 'ready', isCreator: false });
    expect((await bob.openBatch(chatId, chat.messages)).map(r => r.plaintext)).toEqual(['hi bob']);
    await send(server, bob, chatId, 'hi alice');
    const again = await alice.loadChat(chatId);
    expect((await alice.openBatch(chatId, again.chat.messages)).map(r => r.plaintext)).toEqual(['hi bob', 'hi alice']);
  });

  it('creating the same direct chat again reuses it (creator unchanged)', async () => {
    const chatId = await alice.createChat(['bob']);
    expect(await bob.createChat(['alice'])).toBe(chatId);
    expect(bob.getConversation(chatId).creator).toBe('alice');
  });

  it('openLive syncs a newer epoch before decrypting a live message', async () => {
    const chatId = await alice.createChat(['bob']);
    await bob.loadChat(chatId);                                   // bob refreshes its leaf → epoch 1
    const resp = await send(server, bob, chatId, 'after refresh');
    expect(alice.getConversation(chatId).epoch).toBe(0);
    expect(await alice.openLive(chatId, resp.message.envelope)).toBe('after refresh');
    expect(alice.getConversation(chatId).epoch).toBe(1);
  });

  it('recovers send counters after reload so keys are never reused', async () => {
    const chatId = await alice.createChat(['bob']);
    await send(server, alice, chatId, 'a0');
    await send(server, alice, chatId, 'a1');
    const fresh = createCryptoManager({ api: server.clientFor('alice'), worker: null });
    await fresh.initialize('alice', async () => { throw new Error('session unlock expected'); });
    await fresh.loadChat(chatId);
    expect(fresh.seal(chatId, 'a2').counter).toBe(2);
  });

  it('previewLastMessage decrypts the chat-list preview lazily', async () => {
    const chatId = await alice.createChat(['bob']);
    await send(server, alice, chatId, 'preview me');
    const { chats } = await server.clientFor('bob').fetchChats();
    expect(await bob.previewLastMessage(chats[0])).toBe('preview me');
    expect(await bob.previewLastMessage({ id: chatId, last_message: null })).toBe('');
  });

  it('throws a FORBIDDEN error for chats the user is not part of', async () => {
    const carol = await makeUser(server, 'carol');
    const chatId = await alice.createChat(['bob']);
    await expect(carol.loadChat(chatId)).rejects.toMatchObject({ code: 'FORBIDDEN' });
  });
});