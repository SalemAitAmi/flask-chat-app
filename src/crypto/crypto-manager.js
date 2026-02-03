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

  async function fetchJson(url, options) {
    const response = await fetch(url, options);
    return response.json();
  }

  async function initializeDirectChatCrypto(chat, username) {
    const nonceData = await fetchJson(`/api/e2e/chat_nonce/${chat.id}`);
    if (nonceData.status !== 'OK') return null;

    const nonce = cryptoUtils.base64ToArrayBuffer(nonceData.salt_nonce);
    const otherParticipant = chat.participants.find(p => p.username !== username);
    if (!otherParticipant) return null;

    const pkData = await fetchJson(`/api/e2e/public_key/${otherParticipant.username}`);
    if (pkData.status !== 'OK' || !pkData.public_key_bundle) return null;

    const masterSeed = directCrypto.setupDirectChatCrypto(
      state.keyPair, otherParticipant.username, chat.id, nonce, pkData.public_key_bundle
    );

    let highestCounter = 0;
    if (chat.messages?.length > 0) {
      for (const msg of chat.messages) {
        if (msg.message) {
          try { const e = JSON.parse(msg.message); if (e.counter > highestCounter) highestCounter = e.counter; } catch {}
        }
      }
    }

    directCrypto.initializeConversation(chat.id.toString(), masterSeed);

    let lastMessageDecrypted = null;
    if (chat.last_message?.message) {
      try {
        lastMessageDecrypted = directCrypto.decryptInboundMessage(chat.id.toString(), JSON.parse(chat.last_message.message));
      } catch { lastMessageDecrypted = '[Failed to decrypt]'; }
    }

    const conversationData = {
      masterSeed, lastMessage: lastMessageDecrypted, nonce,
      isGroupChat: false, otherParticipant: otherParticipant.username,
      nextCounter: highestCounter + 1
    };
    state.conversations.set(chat.id, conversationData);
    return conversationData;
  }

  /**
   * Load pre-key private keys from IndexedDB for proxy branch verification.
   * Falls back to localStorage (legacy) if IndexedDB returns null.
   */
  async function loadProxyBranchKeys(proxyBranch, username) {
    const myKeys = {
      memberId: username,
      identityPrivate: state.keyPair.privateKey,
      signedPreKeyPrivate: null,
      oneTimePreKeyPrivate: null
    };

    if (!proxyBranch) return myKeys;

    // Load signed pre-key private
    if (proxyBranch.usedSignedPreKeyId != null) {
      myKeys.signedPreKeyPrivate = await storage.getStoredPrivateKey(
        'signed', proxyBranch.usedSignedPreKeyId, cryptoUtils.hexToBytes
      );
      // Fallback to legacy localStorage if IndexedDB returned null
      if (!myKeys.signedPreKeyPrivate) {
        myKeys.signedPreKeyPrivate = cryptoUtils.getStoredPrivateKey('signed', proxyBranch.usedSignedPreKeyId);
        if (myKeys.signedPreKeyPrivate) {
          console.warn('[CryptoManager] Signed pre-key found in legacy localStorage, migrating...');
          await storage.storeSignedPreKey(proxyBranch.usedSignedPreKeyId, cryptoUtils.bytesToHex(myKeys.signedPreKeyPrivate));
        }
      }
      if (!myKeys.signedPreKeyPrivate) {
        console.error(`[CryptoManager] Missing signed pre-key private for ID ${proxyBranch.usedSignedPreKeyId}`);
      }
    }

    // Load one-time pre-key private
    if (proxyBranch.usedPreKeyId != null) {
      myKeys.oneTimePreKeyPrivate = await storage.getStoredPrivateKey(
        'oneTime', proxyBranch.usedPreKeyId, cryptoUtils.hexToBytes
      );
      if (!myKeys.oneTimePreKeyPrivate) {
        myKeys.oneTimePreKeyPrivate = cryptoUtils.getStoredPrivateKey('oneTime', proxyBranch.usedPreKeyId);
        if (myKeys.oneTimePreKeyPrivate) {
          console.warn('[CryptoManager] One-time pre-key found in legacy localStorage, migrating...');
          await storage.storeOneTimePreKey(proxyBranch.usedPreKeyId, cryptoUtils.bytesToHex(myKeys.oneTimePreKeyPrivate));
        }
      }
      if (!myKeys.oneTimePreKeyPrivate) {
        console.error(`[CryptoManager] Missing one-time pre-key private for ID ${proxyBranch.usedPreKeyId}`);
      }
    }

    return myKeys;
  }

  async function initializeGroupChatCrypto(chat, username) {
    try {
      const treeResponse = await fetchJson(`/api/group/tree_state/${chat.id}`);
      let treeState = treeResponse.status === 'OK' ? treeResponse.tree_state : null;

      const members = [];
      const preKeyBundles = new Map();

      for (const participant of chat.participants) {
        if (participant.username === username) {
          members.push({ id: participant.username, publicKey: state.keyPair.publicKey, privateKey: state.keyPair.privateKey });
        } else {
          try {
            const pkData = await fetchJson(`/api/e2e/public_key/${participant.username}`);
            if (pkData.status === 'OK' && pkData.public_key_bundle) {
              const bundle = pkData.public_key_bundle;
              members.push({ id: participant.username, publicKey: cryptoUtils.hexToBytes(bundle.identity_key), privateKey: null });
              if (bundle.signed_pre_key || bundle.one_time_pre_keys?.length > 0) {
                preKeyBundles.set(participant.username, bundle);
              }
            }
          } catch {}
        }
      }

      if (treeState) {
        // Extract proxy branch info from serialized tree state
        const proxyBranch = treeState.tree?.proxyBranches?.[username];
        const myKeys = await loadProxyBranchKeys(proxyBranch, username);
        await groupCrypto.joinGroup(chat.id.toString(), treeState, myKeys);
      } else {
        await groupCrypto.initializeGroup(chat.id.toString(), members, state.keyPair, preKeyBundles);
        const newTreeState = groupCrypto.getTreeState(chat.id.toString());
        await fetchJson('/api/group/tree_state', {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ chat_id: chat.id, tree_state: newTreeState })
        });
      }

      let highestCounter = 0;
      if (chat.messages?.length > 0) {
        for (const msg of chat.messages) {
          if (msg.message) {
            try { const e = JSON.parse(msg.message); if (e.counter > highestCounter) highestCounter = e.counter; } catch {}
          }
        }
      }

      let lastMessageDecrypted = null;
      if (chat.last_message?.message) {
        try {
          lastMessageDecrypted = groupCrypto.decryptMessage(chat.id.toString(), JSON.parse(chat.last_message.message));
        } catch { lastMessageDecrypted = '[Failed to decrypt]'; }
      }

      const conversationData = {
        isGroupChat: true,
        participants: chat.participants.map(p => p.username),
        nextCounter: highestCounter + 1,
        lastMessage: lastMessageDecrypted
      };
      state.conversations.set(chat.id, conversationData);
      return conversationData;
    } catch (error) {
      console.error('[CryptoManager] Error initializing group chat crypto:', error);
      return null;
    }
  }

  async function initializeChatCrypto(chat, username) {
    const isGroup = chat.participants.length > 2 || chat.type === 'group';
    return isGroup ? initializeGroupChatCrypto(chat, username) : initializeDirectChatCrypto(chat, username);
  }

  return {
    async initialize(username, promptForPassphrase) {
      if (!username) return false;
      if (state.initialized) return true;

      try {
        // Migrate localStorage to IndexedDB before any key lookups
        await storage.migrateFromLocalStorage();

        let passphrase = storage.getStoredPassphrase();
        if (!passphrase) {
          passphrase = await promptForPassphrase();
          if (!passphrase) return false;
        }

        const saltData = await fetchJson(`/api/e2e/passphrase_salt/${username}`);
        const publicKeyData = await fetchJson(`/api/e2e/public_key/${username}`);

        if (saltData.status !== 'OK' || publicKeyData.status !== 'OK') {
          storage.clearStoredPassphrase();
          await storage.clearStoredPreKeys();
          return false;
        }

        const salt = cryptoUtils.base64ToArrayBuffer(saltData.passphrase_salt);
        const isValid = directCrypto.validatePassphraseWithPublicKey(
          passphrase, salt, publicKeyData.public_key_bundle
        );

        if (!isValid) {
          storage.clearStoredPassphrase();
          return await this.initialize(username, promptForPassphrase);
        }

        const keyPair = cryptoUtils.deriveKeyPairFromPassphrase(passphrase, salt);
        state.keyPair = keyPair;
        state.username = username;
        storage.storePassphrase(passphrase);

        decryptWorkerManager.initialize().catch(e =>
          console.warn('[CryptoManager] Decrypt worker init warning:', e)
        );

        let chats = [];
        try {
          const resp = await fetchJson('/api/chats');
          if (resp.status === 'OK') chats = resp.chats;
        } catch {}

        const results = await Promise.allSettled(
          chats.map(chat => initializeChatCrypto(chat, username))
        );
        for (let i = 0; i < results.length; i++) {
          if (results[i].status === 'rejected') {
            console.error(`[CryptoManager] Failed to init chat ${chats[i].id}:`, results[i].reason);
          }
        }

        state.initialized = true;
        return true;
      } catch (error) {
        console.error('[CryptoManager] E2E setup error:', error);
        storage.clearStoredPassphrase();
        return false;
      }
    },

    async initializeConversation(chatId) {
      if (state.conversations.has(chatId)) return true;
      if (!state.initialized || !state.keyPair) return false;
      try {
        const chatData = await fetchJson(`/api/chat/${chatId}`);
        if (chatData.status !== 'OK') return false;
        await initializeChatCrypto(chatData.chat, state.username);
        return true;
      } catch (e) {
        console.error(`[CryptoManager] initializeConversation ${chatId} failed:`, e);
        return false;
      }
    },

    isInitialized() { return state.initialized; },
    hasConversation(chatId) { return state.conversations.has(chatId); },
    getConversation(chatId) { return state.conversations.get(chatId); },
    getAllConversations() { return state.conversations; },
    getDirectCrypto() { return directCrypto; },
    getGroupCrypto() { return groupCrypto; },
    getKeyPair() { return state.keyPair; },
    getUsername() { return state.username; },

    isGroupChat(chatId) {
      return state.conversations.get(parseInt(chatId))?.isGroupChat || false;
    },

    async encryptMessage(chatId, message, counter) {
      const chatIdStr = chatId.toString();
      const conv = state.conversations.get(parseInt(chatId));
      if (!conv) throw new Error(`Conversation ${chatId} not initialized`);
      return conv.isGroupChat
        ? groupCrypto.encryptMessage(chatIdStr, message)
        : directCrypto.encryptOutboundMessage(chatIdStr, message, counter);
    },

    decryptMessage(chatId, encryptedMessage) {
      const chatIdStr = chatId.toString();
      const conv = state.conversations.get(parseInt(chatId));
      if (!conv) throw new Error(`Conversation ${chatId} not initialized`);
      if (conv.isGroupChat || encryptedMessage.algorithm === 'ChaCha20-Poly1305-TBGDH') {
        return groupCrypto.decryptMessage(chatIdStr, encryptedMessage);
      }
      return directCrypto.decryptInboundMessage(chatIdStr, encryptedMessage);
    },

    async decryptMessageBatch(chatId, messages) {
      const chatIdStr = chatId.toString();
      const conv = state.conversations.get(parseInt(chatId));
      if (!conv) return messages.map(() => ({ plaintext: null, error: 'Not initialized' }));

      if (decryptWorkerManager.ready && !conv.isGroupChat && conv.masterSeed) {
        try {
          return await decryptWorkerManager.decryptDirectBatch(chatIdStr, messages, conv.masterSeed);
        } catch (e) {
          console.warn('[CryptoManager] Worker decrypt failed, falling back:', e);
        }
      }

      return messages.map(msg => {
        if (!msg.message) return { plaintext: null, error: 'No message' };
        try {
          const enc = JSON.parse(msg.message);
          const text = conv.isGroupChat
            ? groupCrypto.decryptMessage(chatIdStr, enc)
            : directCrypto.decryptInboundMessage(chatIdStr, enc);
          return { plaintext: text, error: null };
        } catch (e) { return { plaintext: null, error: e.message }; }
      });
    },

    async cleanup() {
      storage.clearStoredPassphrase();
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