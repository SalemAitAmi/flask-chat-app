/**
 * Centralized crypto management.
 * @module crypto/crypto-manager
 */

import { DirectChatCrypto } from './direct.js';
import { GroupChatCrypto } from './group.js';
import * as cryptoUtils from './utils.js';
import * as storage from './storage.js';
import { decryptWorkerManager } from './decrypt-worker-manager.js';

export function createCryptoManager() {
  const directCrypto = new DirectChatCrypto();
  const groupCrypto = new GroupChatCrypto();

  const state = {
    initialized: false,
    keyPair: null,
    conversations: new Map(),
    username: null
  };

  async function fetchJson(url, opts) {
    return (await fetch(url, opts)).json();
  }

  async function initDirectChat(chat, username) {
    const nonceData = await fetchJson(`/api/e2e/chat_nonce/${chat.id}`);
    if (nonceData.status !== 'OK') return null;

    const nonce = cryptoUtils.base64ToArrayBuffer(nonceData.salt_nonce);
    const other = chat.participants.find(p => p.username !== username);
    if (!other) return null;

    const pkData = await fetchJson(`/api/e2e/public_key/${other.username}`);
    if (pkData.status !== 'OK' || !pkData.public_key_bundle) return null;

    const masterSeed = directCrypto.setupDirectChatCrypto(
      state.keyPair, other.username, chat.id, nonce, pkData.public_key_bundle
    );

    let highest = 0;
    for (const m of chat.messages || []) {
      try { const e = JSON.parse(m.message); if (e.counter > highest) highest = e.counter; } catch {}
    }

    directCrypto.initializeConversation(chat.id.toString(), masterSeed);

    let lastDec = null;
    if (chat.last_message?.message) {
      try { lastDec = directCrypto.decryptInboundMessage(chat.id.toString(), JSON.parse(chat.last_message.message)); }
      catch { lastDec = '[Failed to decrypt]'; }
    }

    const conv = {
      masterSeed, lastMessage: lastDec, nonce,
      isGroupChat: false, otherParticipant: other.username,
      nextCounter: highest + 1
    };
    state.conversations.set(chat.id, conv);
    return conv;
  }

  async function loadProxyKeys(proxy, username) {
    const keys = {
      memberId: username,
      identityPrivate: state.keyPair.privateKey,
      signedPreKeyPrivate: null,
      oneTimePreKeyPrivate: null
    };
    if (!proxy) return keys;

    if (proxy.usedSignedPreKeyId != null) {
      keys.signedPreKeyPrivate = await storage.getStoredPrivateKey(
        'signed', proxy.usedSignedPreKeyId, cryptoUtils.hexToBytes, username
      );
      if (!keys.signedPreKeyPrivate) {
        console.error(`[CryptoManager] Missing signed pre-key for ID ${proxy.usedSignedPreKeyId}`);
      }
    }
    if (proxy.usedPreKeyId != null) {
      keys.oneTimePreKeyPrivate = await storage.getStoredPrivateKey(
        'oneTime', proxy.usedPreKeyId, cryptoUtils.hexToBytes, username
      );
      if (!keys.oneTimePreKeyPrivate) {
        console.error(`[CryptoManager] Missing OTK for ID ${proxy.usedPreKeyId}`);
      }
    }
    return keys;
  }

  async function initGroupChat(chat, username) {
    try {
      const treeResp = await fetchJson(`/api/group/tree_state/${chat.id}`);
      const treeState = treeResp.status === 'OK' ? treeResp.tree_state : null;

      const members = [];
      const bundles = new Map();

      for (const p of chat.participants) {
        if (p.username === username) {
          members.push({ id: p.username, publicKey: state.keyPair.publicKey, privateKey: state.keyPair.privateKey });
        } else {
          try {
            const pk = await fetchJson(`/api/e2e/public_key/${p.username}`);
            if (pk.status === 'OK' && pk.public_key_bundle) {
              const b = pk.public_key_bundle;
              members.push({ id: p.username, publicKey: cryptoUtils.hexToBytes(b.identity_key), privateKey: null });
              if (b.signed_pre_key || b.one_time_pre_keys?.length > 0) bundles.set(p.username, b);
            }
          } catch {}
        }
      }

      if (treeState) {
        const proxy = treeState.tree?.proxyBranches?.[username];
        const myKeys = await loadProxyKeys(proxy, username);
        await groupCrypto.joinGroup(chat.id.toString(), treeState, myKeys);
      } else {
        await groupCrypto.initializeGroup(chat.id.toString(), members, state.keyPair, bundles);
        const ts = groupCrypto.getTreeState(chat.id.toString());
        await fetchJson('/api/group/tree_state', {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ chat_id: chat.id, tree_state: ts })
        });
      }

      let highest = 0;
      for (const m of chat.messages || []) {
        try { const e = JSON.parse(m.message); if (e.counter > highest) highest = e.counter; } catch {}
      }

      let lastDec = null;
      if (chat.last_message?.message) {
        try { lastDec = groupCrypto.decryptMessage(chat.id.toString(), JSON.parse(chat.last_message.message)); }
        catch { lastDec = '[Failed to decrypt]'; }
      }

      const conv = {
        isGroupChat: true,
        participants: chat.participants.map(p => p.username),
        nextCounter: highest + 1,
        lastMessage: lastDec
      };
      state.conversations.set(chat.id, conv);
      return conv;
    } catch (err) {
      console.error('[CryptoManager] Group chat init error:', err);
      return null;
    }
  }

  function initChat(chat, username) {
    return (chat.participants.length > 2 || chat.type === 'group')
      ? initGroupChat(chat, username)
      : initDirectChat(chat, username);
  }

  return {
    async initialize(username, promptForPassphrase) {
      if (!username) return false;
      if (state.initialized && state.username === username) return true;
      if (state.username && state.username !== username) await this.cleanup();

      try {
        storage.setCurrentUser(username);

        let passphrase = await storage.getStoredPassphrase(username);
        if (!passphrase) {
          passphrase = await promptForPassphrase();
          if (!passphrase) return false;
        }

        const saltData = await fetchJson(`/api/e2e/passphrase_salt/${username}`);
        const pkData = await fetchJson(`/api/e2e/public_key/${username}`);

        if (saltData.status !== 'OK' || pkData.status !== 'OK') {
          await storage.clearStoredPassphrase(username);
          return false;
        }

        const salt = cryptoUtils.base64ToArrayBuffer(saltData.passphrase_salt);
        if (!directCrypto.validatePassphraseWithPublicKey(passphrase, salt, pkData.public_key_bundle)) {
          await storage.clearStoredPassphrase(username);
          return await this.initialize(username, promptForPassphrase);
        }

        state.keyPair = cryptoUtils.deriveKeyPairFromPassphrase(passphrase, salt);
        state.username = username;
        await storage.storePassphrase(passphrase, username);

        decryptWorkerManager.initialize().catch(e =>
          console.warn('[CryptoManager] Decrypt worker init:', e)
        );

        let chats = [];
        try {
          const r = await fetchJson('/api/chats');
          if (r.status === 'OK') chats = r.chats;
        } catch {}

        const results = await Promise.allSettled(chats.map(c => initChat(c, username)));
        results.forEach((r, i) => {
          if (r.status === 'rejected') console.error(`[CryptoManager] Chat ${chats[i].id}:`, r.reason);
        });

        state.initialized = true;
        return true;
      } catch (err) {
        console.error('[CryptoManager] E2E setup error:', err);
        await storage.clearStoredPassphrase(username);
        return false;
      }
    },

    async initializeConversation(chatId) {
      if (state.conversations.has(chatId)) return true;
      if (!state.initialized || !state.keyPair) return false;
      try {
        const d = await fetchJson(`/api/chat/${chatId}`);
        if (d.status !== 'OK') return false;
        await initChat(d.chat, state.username);
        return true;
      } catch (e) {
        console.error(`[CryptoManager] initConv ${chatId}:`, e);
        return false;
      }
    },

    isInitialized: () => state.initialized,
    hasConversation: (id) => state.conversations.has(id),
    getConversation: (id) => state.conversations.get(id),
    getAllConversations: () => state.conversations,
    getDirectCrypto: () => directCrypto,
    getGroupCrypto: () => groupCrypto,
    getKeyPair: () => state.keyPair,
    getUsername: () => state.username,
    isGroupChat: (id) => state.conversations.get(parseInt(id))?.isGroupChat || false,

    async encryptMessage(chatId, message, counter) {
      const s = chatId.toString(), conv = state.conversations.get(parseInt(chatId));
      if (!conv) throw new Error(`Conversation ${chatId} not initialized`);
      return conv.isGroupChat
        ? groupCrypto.encryptMessage(s, message)
        : directCrypto.encryptOutboundMessage(s, message, counter);
    },

    decryptMessage(chatId, enc) {
      const s = chatId.toString(), conv = state.conversations.get(parseInt(chatId));
      if (!conv) throw new Error(`Conversation ${chatId} not initialized`);
      return (conv.isGroupChat || enc.algorithm === 'ChaCha20-Poly1305-TBGDH')
        ? groupCrypto.decryptMessage(s, enc)
        : directCrypto.decryptInboundMessage(s, enc);
    },

    async decryptMessageBatch(chatId, messages) {
      const s = chatId.toString(), conv = state.conversations.get(parseInt(chatId));
      if (!conv) return messages.map(() => ({ plaintext: null, error: 'Not initialized' }));

      if (decryptWorkerManager.ready && !conv.isGroupChat && conv.masterSeed) {
        try { return await decryptWorkerManager.decryptDirectBatch(s, messages, conv.masterSeed); }
        catch (e) { console.warn('[CryptoManager] Worker fallback:', e); }
      }

      return messages.map(msg => {
        if (!msg.message) return { plaintext: null, error: 'No message' };
        try {
          const e = JSON.parse(msg.message);
          return {
            plaintext: conv.isGroupChat
              ? groupCrypto.decryptMessage(s, e)
              : directCrypto.decryptInboundMessage(s, e),
            error: null
          };
        } catch (e) { return { plaintext: null, error: e.message }; }
      });
    },

    async cleanup() {
      // Only clear runtime state. Passphrase + pre-keys stay in IDB.
      state.initialized = false;
      state.keyPair = null;
      state.username = null;
      state.conversations.clear();
    }
  };
}

if (typeof window !== 'undefined') {
  if (!window._cryptoManagerInstance) window._cryptoManagerInstance = createCryptoManager();
  window.cryptoManager = window._cryptoManagerInstance;
}