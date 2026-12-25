/**
 * CryptoManager — the single façade between the UI and the crypto sub-modules.
 *
 * Owns (client side): the identity (memory only; seed cached wrapped in the keystore),
 * one TBGDH session per conversation (direct = 2 members, group = 3+), pre-key
 * maintenance, and all crypto-related server I/O through the injected `api` client
 * (ARCHITECTURE.md §9). Nothing else in the UI touches a key.
 * @module crypto/manager/crypto-manager
 */
import { api as defaultApi } from '../../services/api.js';
import * as defaultKeystore from '../keystore/keystore.js';
import { decryptWorker as defaultWorker } from '../workers/decrypt-client.js';
import { decryptBatch as decryptBatchOnMainThread } from '../workers/decrypt-handler.js';
import { deriveIdentity, identityFromSeed, identityMatchesRecord, identityPublicRecord, isValidIdentityRecord } from '../identity/identity.js';
import { derivePreKey, verifyPreKeyRecord, buildPreKeyUpload, PREKEY_POLICY, PREKEY_TYPES } from '../identity/prekeys.js';
import { GroupSession } from '../group/group-session.js';
import { MAX_MEMBERS, MIN_MEMBERS, GROUP_THRESHOLD } from '../group/constants.js';
import { bytesToHex, base64ToBytes } from '../primitives/encoding.js';
import { CryptoError } from '../errors.js';

const STATUS_ERRORS = {
  empty: ['Waiting for the conversation creator to set up encryption', 'NOT_READY'],
  removed: ['You are no longer a member of this conversation', 'REMOVED'],
  pending: ['Encryption state is incomplete', 'NOT_READY']
};

function ok(data, what = 'request') {
  if (!data || data.status !== 'OK') {
    throw new CryptoError(`${what} failed: ${data?.message || data?.status || 'no response'}`, data?.status || 'API');
  }
  return data;
}

function parseEnvelope(raw) {
  if (raw && typeof raw === 'object') return raw;
  try { return JSON.parse(raw); } catch { return null; }
}

function normalizeChat(chat) {
  return { ...chat, messages: (chat.messages || []).map(m => ({ ...m, envelope: parseEnvelope(m.envelope) })) };
}

export function createCryptoManager({ api = defaultApi, keystore = defaultKeystore, worker = defaultWorker } = {}) {
  const state = {
    username: null,
    identity: null,
    signedPreKeyId: null,
    initialized: false,
    initPromise: null,
    legacyPurged: false,
    conversations: new Map()   // chatId → conversation record (see newConversation)
  };

  const requireInit = () => {
    if (!state.initialized) throw new CryptoError('crypto manager not initialized', 'NOT_INITIALIZED');
  };

  // ───────────────────────────── identity ─────────────────────────────

  async function purgeLegacyOnce() {
    if (state.legacyPurged) return;
    state.legacyPurged = true;
    try { await keystore.purgeLegacyStorage(); } catch { /* best effort */ }
  }

  /** Cached unlock: this tab's session copy first, then the login-password-wrapped copy. */
  async function unlockFromCache(username, record, password) {
    const sessionSeed = await keystore.loadSessionSeed(username);
    if (sessionSeed) {
      const id = identityFromSeed(sessionSeed);
      if (identityMatchesRecord(id, record)) return { identity: id, source: 'session' };
      await keystore.closeSessions(username);
    }
    if (password) {
      const seed = await keystore.unwrapPasswordWrappedSeed(username, password);
      if (seed) {
        const id = identityFromSeed(seed);
        if (identityMatchesRecord(id, record)) return { identity: id, source: 'password' };
        await keystore.clearPasswordWrappedSeed(username);   // stale (account re-registered)
      }
    }
    return null;
  }

  async function promptIdentity(username, record, promptForPassphrase) {
    const salt = base64ToBytes(ok(await api.fetchPassphraseSalt(username), 'passphrase salt').passphrase_salt);
    let retry = false;
    for (;;) {
      const passphrase = await promptForPassphrase({ retry });
      if (!passphrase) return null;
      try {
        const id = deriveIdentity(passphrase, salt);
        if (identityMatchesRecord(id, record)) return id;
      } catch { /* too short etc. → retry */ }
      retry = true;
    }
  }

  async function persistUnlock(username, identity, { password, source }) {
    if (password && source !== 'password') await keystore.storePasswordWrappedSeed(username, identity.seed, password);
    if (source !== 'session') await keystore.openSession(username, identity.seed);
  }

  function establish(username, identity) {
    state.identity = identity;
    state.username = username;
    state.signedPreKeyId = null;
    state.initialized = true;
    keystore.setSessionUser(username);
    worker?.initialize?.().catch(() => {});
  }

  /**
   * @param {string} username
   * @param {({retry:boolean})=>Promise<string|null>} promptForPassphrase
   * @param {{password?: string}} [options] login password, available right after login
   */
  async function initialize(username, promptForPassphrase, { password = null } = {}) {
    if (!username) return false;
    if (state.initialized && state.username === username) return true;
    if (state.initPromise) return state.initPromise;
    state.initPromise = (async () => {
      try {
        if (state.username && state.username !== username) await cleanup();
        await purgeLegacyOnce();
        const record = ok(await api.fetchPublicKeys(username), 'key directory');
        if (!isValidIdentityRecord(record)) throw new CryptoError('server identity record is malformed');
        let unlocked = await unlockFromCache(username, record, password);
        if (!unlocked) {
          const identity = await promptIdentity(username, record, promptForPassphrase);
          if (!identity) return false;
          unlocked = { identity, source: 'passphrase' };
        }
        await persistUnlock(username, unlocked.identity, { password, source: unlocked.source });
        establish(username, unlocked.identity);
        return true;
      } catch (e) {
        console.error('[CryptoManager] initialize:', e);
        return false;
      } finally {
        state.initPromise = null;
      }
    })();
    return state.initPromise;
  }

  /** After registration: skip the PBKDF2 round-trip; cache the seed wrapped. */
  async function adoptIdentity(username, identity, { password = null } = {}) {
    await purgeLegacyOnce();
    await persistUnlock(username, identity, { password, source: 'registration' });
    establish(username, identity);
  }

  async function cleanup() {
    state.username = null;
    state.identity = null;
    state.signedPreKeyId = null;
    state.initialized = false;
    state.conversations.clear();
  }

  /** Logout. forgetDevice also removes the password-wrapped seed (nothing of this user remains). */
  async function signOut({ forgetDevice = false } = {}) {
    const username = state.username;
    if (username) {
      try {
        if (forgetDevice) await keystore.clearUserData(username);
        else await keystore.closeSessions(username);
      } catch (e) { console.warn('[CryptoManager] signOut storage cleanup:', e); }
    }
    keystore.clearSessionUser();
    await cleanup();
  }

  // ───────────────────────────── pre-keys ─────────────────────────────

  /** KEY-LIFECYCLE.md §1: rotate SPK on age, replenish OTPKs on low unclaimed count. */
  async function maintainPreKeys() {
    requireInit();
    const status = ok(await api.fetchPreKeyStatus(state.username), 'pre-key status');
    const ageMs = status.signed_prekey_created_at ? Date.now() - status.signed_prekey_created_at * 1000 : Infinity;
    const rotateSpk = status.signed_prekey_id == null || ageMs > PREKEY_POLICY.SPK_ROTATION_MS;
    const replenish = (status.unclaimed_onetime_count ?? 0) < PREKEY_POLICY.REPLENISH_BELOW;
    let signedPreKeyId = status.signed_prekey_id;
    if (rotateSpk || replenish) {
      if (rotateSpk) signedPreKeyId = (status.signed_prekey_id ?? 0) + 1;
      const payload = buildPreKeyUpload(state.identity, {
        signedKeyId: rotateSpk ? signedPreKeyId : null,
        oneTimeStart: replenish ? status.next_onetime_key_id : null,
        oneTimeCount: replenish ? PREKEY_POLICY.REPLENISH_BATCH : 0
      });
      ok(await api.uploadPreKeys(payload), 'pre-key upload');
    }
    state.signedPreKeyId = signedPreKeyId;
    return { signedPreKeyId, rotated: rotateSpk, replenished: replenish };
  }

  async function currentSignedPreKey() {
    if (state.signedPreKeyId == null) await maintainPreKeys();
    return derivePreKey(state.identity, PREKEY_TYPES.SIGNED, state.signedPreKeyId);
  }

  /** Claim a bundle for `username` and turn it into a verified leaf record. */
  async function claimLeafFor(username) {
    const b = ok(await api.claimPreKey(username), `pre-key claim for ${username}`);
    if (!isValidIdentityRecord(b)) throw new CryptoError(`${username}: malformed key record`);
    if (!verifyPreKeyRecord(b.signing_key, PREKEY_TYPES.SIGNED, b.signed_pre_key)) throw new CryptoError(`${username}: invalid signed pre-key signature`);
    let init = { type: PREKEY_TYPES.SIGNED, record: b.signed_pre_key };
    if (b.one_time_pre_key) {
      if (!verifyPreKeyRecord(b.signing_key, PREKEY_TYPES.ONE_TIME, b.one_time_pre_key)) throw new CryptoError(`${username}: invalid one-time pre-key signature`);
      init = { type: PREKEY_TYPES.ONE_TIME, record: b.one_time_pre_key };
    }
    return { owner: username, signingKey: b.signing_key, publicKey: init.record.public_key, keyRef: { type: init.type, id: init.record.key_id } };
  }

  function myLeafRecord(spk) {
    return { owner: state.username, signingKey: bytesToHex(state.identity.sig.publicKey),
             publicKey: bytesToHex(spk.publicKey), keyRef: { type: PREKEY_TYPES.SIGNED, id: spk.keyId } };
  }

  // ──────────────────────────── conversations ────────────────────────────

  function newConversation(chat) {
    return { chatId: Number(chat.id), name: chat.name ?? null, creator: chat.creator, participants: chat.participants,
             session: new GroupSession({ chatId: chat.id, username: state.username, identity: state.identity }),
             error: null, forbidden: false, lock: Promise.resolve() };
  }

  /** Serialises sync/commit work per conversation so commits are never applied twice. */
  function withLock(conv, fn) {
    const run = conv.lock.then(fn);
    conv.lock = run.catch(() => {});
    return run;
  }

  function statusOf(conv) {
    if (conv.forbidden) return 'removed';
    if (conv.error) return 'error';
    return conv.session.status;
  }

  function view(conv) {
    const s = conv.session;
    const members = s.epoch >= 0 ? s.members : conv.participants.map(p => p.username);
    return { chatId: conv.chatId, name: conv.name, creator: conv.creator, isCreator: conv.creator === state.username,
             kind: members.length >= GROUP_THRESHOLD ? 'group' : 'direct',
             members, participants: members.map(username => ({ username })),
             status: statusOf(conv), error: conv.error, epoch: s.epoch, needsLeafRefresh: s.needsLeafRefresh() };
  }

  function requireCreator(conv) {
    if (conv.creator !== state.username) throw new CryptoError('Only the conversation creator can add or remove members', 'NOT_CREATOR');
  }

  async function fetchChatOrThrow(chatId, messages) {
    const data = await api.fetchChat(chatId, { messages });
    if (data.status === 'FORBIDDEN') {
      const conv = state.conversations.get(chatId);
      if (conv) conv.forbidden = true;
      throw new CryptoError('You are not a member of this conversation', 'FORBIDDEN');
    }
    return normalizeChat(ok(data, 'chat').chat);
  }

  /** Epoch 0: only the creator may create it (server and clients enforce). */
  async function bootstrap(conv) {
    const spk = await currentSignedPreKey();
    const leaves = [myLeafRecord(spk)];
    for (const p of conv.participants) if (p.username !== state.username) leaves.push(await claimLeafFor(p.username));
    const record = conv.session.buildCreate({ leaves, signedPreKey: spk });
    const resp = await api.commitEpoch(conv.chatId, record);
    if (resp.status === 'CONFLICT') return false;
    ok(resp, 'conversation setup');
    conv.session.apply(record, { trustedSigningKeys: { [state.username]: bytesToHex(state.identity.sig.publicKey) } });
    return true;
  }

  /** Pull and apply every commit newer than the session's epoch (caller holds the lock). */
  async function doSync(conv, { allowRefresh = true } = {}) {
    const s = conv.session;
    const resp = await api.fetchEpochs(conv.chatId, s.epoch + 1);
    if (resp.status === 'FORBIDDEN') { conv.forbidden = true; return view(conv); }
    let epochs = ok(resp, 'epoch log').epochs;
    if (epochs.length === 0 && s.epoch < 0) {
      if (conv.creator !== state.username) return view(conv);          // waiting for the creator
      if (await bootstrap(conv)) return view(conv);
      epochs = ok(await api.fetchEpochs(conv.chatId, 0), 'epoch log').epochs;
    }
    try {
      for (const rec of epochs) {
        const body = JSON.parse(rec.body);
        if (body.epoch <= s.epoch) continue;
        let trusted = null;
        if (body.epoch === 0) {
          if (body.committer !== conv.creator) throw new CryptoError(`epoch 0 was not created by the conversation creator ${conv.creator}`);
          trusted = { [body.committer]: ok(await api.fetchPublicKeys(body.committer), 'key directory').signing_key };
        }
        s.apply(rec, { trustedSigningKeys: trusted });
      }
      conv.error = null;
    } catch (e) {
      conv.error = `Conversation state could not be verified: ${e.message}`;
      console.error('[CryptoManager] sync:', e);
      return view(conv);
    }
    if (allowRefresh && s.isReady && s.needsLeafRefresh()) {
      try { await doCommit(conv, (session, spk) => session.buildUpdate(spk)); }
      catch (e) { console.warn('[CryptoManager] leaf refresh deferred:', e.message); }
    }
    return view(conv);
  }

  /** Build → upload → apply, rebasing on epoch conflicts (caller holds the lock). */
  async function doCommit(conv, build) {
    for (let attempt = 0; attempt < 3; attempt++) {
      const spk = await currentSignedPreKey();
      const record = build(conv.session, spk);
      const resp = await api.commitEpoch(conv.chatId, record);
      if (resp.status === 'OK') {
        conv.session.apply(record);
        if (resp.participants) conv.participants = resp.participants;
        return view(conv);
      }
      if (resp.status !== 'CONFLICT') throw new CryptoError(resp.message || 'commit rejected', resp.status);
      await doSync(conv, { allowRefresh: false });
      if (conv.error) throw new CryptoError(conv.error, 'STATE');
    }
    throw new CryptoError('commit conflict: conversation changed repeatedly', 'CONFLICT');
  }

  async function ensureConversation(chatId) {
    requireInit();
    chatId = Number(chatId);
    let conv = state.conversations.get(chatId);
    if (conv && conv.session.epoch >= 0) return conv;
    if (!conv) {
      const chat = await fetchChatOrThrow(chatId, false);
      conv = state.conversations.get(chatId) ?? newConversation(chat);
      state.conversations.set(chatId, conv);
    }
    await withLock(conv, () => doSync(conv));
    return conv;
  }

  async function loadChat(chatId) {
    requireInit();
    chatId = Number(chatId);
    const chat = await fetchChatOrThrow(chatId, true);
    let conv = state.conversations.get(chatId);
    if (!conv) { conv = newConversation(chat); state.conversations.set(chatId, conv); }
    else Object.assign(conv, { name: chat.name ?? null, creator: chat.creator, participants: chat.participants, forbidden: false });
    await withLock(conv, () => doSync(conv));
    for (const m of chat.messages) if (m.envelope) conv.session.noteOwnMessage(m.envelope);
    return { chat, conversation: view(conv) };
  }

  /** One recipient → direct chat (reused if it exists); more → group. Caller becomes creator. */
  async function createChat(recipients) {
    requireInit();
    const others = [...new Set(recipients.map(r => r.trim()).filter(Boolean))].filter(u => u !== state.username);
    if (others.length === 0) throw new CryptoError('at least one recipient is required');
    if (others.length + 1 > MAX_MEMBERS) throw new CryptoError(`at most ${MAX_MEMBERS} participants`);
    const chatId = ok(await api.createChat(others), 'chat creation').chat_id;
    const conv = await ensureConversation(chatId);
    if (conv.error) throw new CryptoError(conv.error, 'STATE');
    return chatId;
  }

  /** Creator only. Adding to a direct chat promotes it and starts a history boundary. */
  async function addMember(chatId, username) {
    const conv = await ensureConversation(chatId);
    requireCreator(conv);
    if (conv.session.members.includes(username)) throw new CryptoError(`${username} is already a member`);
    if (conv.session.members.length >= MAX_MEMBERS) throw new CryptoError(`at most ${MAX_MEMBERS} members`);
    const leaf = await claimLeafFor(username);
    return withLock(conv, () => doCommit(conv, (s, spk) =>
      s.buildAdd(leaf, spk, { shareHistory: s.members.length >= GROUP_THRESHOLD })));
  }

  /** Creator only. Removing down to two members demotes the group to a direct chat. */
  async function removeMember(chatId, username) {
    const conv = await ensureConversation(chatId);
    requireCreator(conv);
    if (conv.session.members.length - 1 < MIN_MEMBERS) throw new CryptoError(`a conversation needs at least ${MIN_MEMBERS} members`);
    return withLock(conv, () => doCommit(conv, (s, spk) => s.buildRemove(username, spk)));
  }

  /** Replace my pre-key leaf with a fresh self-generated key (TBGDH-PROTOCOL.md §10 step 3). */
  async function refreshOwnLeaf(chatId) {
    const conv = await ensureConversation(chatId);
    return withLock(conv, () => doCommit(conv, (s, spk) => s.buildUpdate(spk)));
  }

  /** `chat_epoch` socket notification: pull the new commits. */
  async function handleEpochEvent(chatId) {
    const conv = state.conversations.get(Number(chatId));
    if (!conv) return null;
    return withLock(conv, () => doSync(conv));
  }

  // ────────────────────────────── messages ──────────────────────────────

  function readySession(chatId) {
    const conv = state.conversations.get(Number(chatId));
    if (!conv) throw new CryptoError(`conversation ${chatId} not loaded`, 'NOT_LOADED');
    const status = statusOf(conv);
    if (status === 'ready') return conv.session;
    if (status === 'error') throw new CryptoError(conv.error, 'STATE');
    const [message, code] = STATUS_ERRORS[status] || ['Encryption not ready', 'NOT_READY'];
    throw new CryptoError(message, code);
  }

  function seal(chatId, plaintext) { return readySession(chatId).seal(plaintext); }

  function open(chatId, envelope) {
    const env = parseEnvelope(envelope);
    if (!env) throw new CryptoError('malformed envelope', 'ENVELOPE');
    return readySession(chatId).open(env);
  }

  /** Live messages may arrive before the `chat_epoch` event is processed: sync once and retry. */
  async function openLive(chatId, envelope) {
    const env = parseEnvelope(envelope);
    try {
      return open(chatId, env);
    } catch (e) {
      const conv = state.conversations.get(Number(chatId));
      if (conv && e.code === 'EPOCH_UNAVAILABLE' && env?.epoch > conv.session.epoch) {
        await withLock(conv, () => doSync(conv));
        return open(chatId, env);
      }
      throw e;
    }
  }

  async function openBatch(chatId, messages) {
    let session;
    try { session = readySession(chatId); }
    catch (e) { return messages.map(() => ({ plaintext: null, error: e.message, code: e.code })); }
    const keyMaterial = session.exportForWorker();
    const payload = messages.map(m => ({ envelope: m.envelope }));
    if (worker?.ready) {
      try { return await worker.decryptBatch(keyMaterial, chatId, payload); }
      catch (e) { console.warn('[CryptoManager] worker batch failed, falling back:', e.message); }
    }
    return decryptBatchOnMainThread(keyMaterial, String(chatId), payload);
  }

  /** Chat-list preview: ensure the session exists, then decrypt the last envelope. */
  async function previewLastMessage(chat) {
    if (!chat.last_message) return '';
    try {
      await ensureConversation(chat.id);
      return await openLive(chat.id, chat.last_message.envelope);
    } catch (e) {
      return e.code === 'EPOCH_UNAVAILABLE' ? '[Sent before you joined]' : `[${e.message}]`;
    }
  }

  return {
    initialize, adoptIdentity, signOut, cleanup,
    isInitialized: () => state.initialized,
    getUsername: () => state.username,
    getPublicRecord: () => (state.identity ? identityPublicRecord(state.identity) : null),
    maintainPreKeys,
    loadChat, ensureConversation, createChat, addMember, removeMember, refreshOwnLeaf, handleEpochEvent,
    getConversation: (chatId) => { const c = state.conversations.get(Number(chatId)); return c ? view(c) : null; },
    getGroupSummary: (chatId) => state.conversations.get(Number(chatId))?.session?.summary() ?? null,
    forgetConversation: (chatId) => state.conversations.delete(Number(chatId)),
    seal, open, openLive, openBatch, previewLastMessage
  };
}