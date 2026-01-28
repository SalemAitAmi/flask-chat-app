/**
 * Centralized crypto management.
 * @module crypto/crypto-manager
 */

import { DirectChatCrypto } from './direct.js';
import { GroupChatCrypto } from './group.js';
import * as cryptoUtils from './utils.js';

/**
 * Creates a crypto manager instance.
 * @returns {Object} Crypto manager API
 */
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

    // Fetch other participant's public key bundle
    const pkData = await fetchJson(`/api/e2e/public_key/${otherParticipant.username}`);
    if (pkData.status !== 'OK' || !pkData.public_key_bundle) return null;

    const masterSeed = directCrypto.setupDirectChatCrypto(
      state.keyPair,
      otherParticipant.username,
      chat.id,
      nonce,
      pkData.public_key_bundle
    );

    let highestCounter = 0;
    if (chat.messages && chat.messages.length > 0) {
      for (const msg of chat.messages) {
        if (msg.message) {
          try {
            const encryptedMsg = JSON.parse(msg.message);
            if (encryptedMsg.counter !== undefined && encryptedMsg.counter > highestCounter) {
              highestCounter = encryptedMsg.counter;
            }
          } catch {}
        }
      }
    }

    directCrypto.initializeConversation(chat.id.toString(), masterSeed);

    let lastMessageDecrypted = null;
    if (chat.last_message && chat.last_message.message) {
      try {
        const encryptedMessage = JSON.parse(chat.last_message.message);
        lastMessageDecrypted = directCrypto.decryptInboundMessage(chat.id.toString(), encryptedMessage);
      } catch {
        lastMessageDecrypted = '[Failed to decrypt]';
      }
    }

    const conversationData = {
      masterSeed,
      lastMessage: lastMessageDecrypted,
      nonce,
      isGroupChat: false,
      otherParticipant: otherParticipant.username,
      nextCounter: highestCounter + 1
    };

    state.conversations.set(chat.id, conversationData);
    return conversationData;
  }

  async function initializeGroupChatCrypto(chat, username) {
    try {
      const treeResponse = await fetchJson(`/api/group/tree_state/${chat.id}`);
      let treeState = null;
      if (treeResponse.status === 'OK' && treeResponse.tree_state) {
        treeState = treeResponse.tree_state;
      }

      const members = [];
      const preKeyBundles = new Map();

      for (const participant of chat.participants) {
        if (participant.username === username) {
          members.push({
            id: participant.username,
            publicKey: state.keyPair.publicKey,
            privateKey: state.keyPair.privateKey
          });
        } else {
          try {
            const pkData = await fetchJson(`/api/e2e/public_key/${participant.username}`);
            if (pkData.status === 'OK' && pkData.public_key_bundle) {
              const bundle = pkData.public_key_bundle;
              const publicKey = cryptoUtils.hexToBytes(bundle.identity_key);
              members.push({ id: participant.username, publicKey, privateKey: null });
              if (bundle.signed_pre_key || bundle.one_time_pre_keys?.length > 0) {
                preKeyBundles.set(participant.username, bundle);
              }
            }
          } catch {}
        }
      }

      if (treeState) {
        const myKeys = {
          memberId: username,
          identityPrivate: state.keyPair.privateKey,
          signedPreKeyPrivate: cryptoUtils.getStoredPrivateKey('signed',
            treeState.tree?.proxyBranches?.[username]?.usedSignedPreKeyId),
          oneTimePreKeyPrivate: cryptoUtils.getStoredPrivateKey('oneTime',
            treeState.tree?.proxyBranches?.[username]?.usedPreKeyId)
        };
        await groupCrypto.joinGroup(chat.id.toString(), treeState, myKeys);
      } else {
        await groupCrypto.initializeGroup(chat.id.toString(), members, state.keyPair, preKeyBundles);
        const newTreeState = groupCrypto.getTreeState(chat.id.toString());
        await fetchJson('/api/group/tree_state', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ chat_id: chat.id, tree_state: newTreeState })
        });
      }

      let highestCounter = 0;
      if (chat.messages && chat.messages.length > 0) {
        for (const msg of chat.messages) {
          if (msg.message) {
            try {
              const encryptedMsg = JSON.parse(msg.message);
              if (encryptedMsg.counter !== undefined && encryptedMsg.counter > highestCounter) {
                highestCounter = encryptedMsg.counter;
              }
            } catch {}
          }
        }
      }

      // Decrypt last message for preview
      let lastMessageDecrypted = null;
      if (chat.last_message && chat.last_message.message) {
        try {
          const encryptedMessage = JSON.parse(chat.last_message.message);
          lastMessageDecrypted = groupCrypto.decryptMessage(chat.id.toString(), encryptedMessage);
        } catch {
          lastMessageDecrypted = '[Failed to decrypt]';
        }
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
    const isGroupChat = chat.participants.length > 2 || chat.type === 'group';
    if (isGroupChat) return initializeGroupChatCrypto(chat, username);
    return initializeDirectChatCrypto(chat, username);
  }

  return {
    async initialize(username, promptForPassphrase) {
      if (!username) return false;
      if (state.initialized) return true;

      try {
        let passphrase = cryptoUtils.getStoredE2EPassphrase();
        if (!passphrase) {
          passphrase = await promptForPassphrase();
          if (!passphrase) return false;
        }

        const saltData = await fetchJson(`/api/e2e/passphrase_salt/${username}`);
        const publicKeyData = await fetchJson(`/api/e2e/public_key/${username}`);

        if (saltData.status !== 'OK' || publicKeyData.status !== 'OK') return false;

        const salt = cryptoUtils.base64ToArrayBuffer(saltData.passphrase_salt);
        const isValid = directCrypto.validatePassphraseWithPublicKey(
          passphrase, salt, publicKeyData.public_key_bundle
        );

        if (!isValid) {
          cryptoUtils.clearStoredE2EPassphrase();
          return await this.initialize(username, promptForPassphrase);
        }

        const keyPair = cryptoUtils.deriveKeyPairFromPassphrase(passphrase, salt);
        state.keyPair = keyPair;
        state.username = username;
        cryptoUtils.storeE2EPassphrase(passphrase);

        // Fetch and initialize all chats
        let chats = [];
        try {
          const chatsResponse = await fetchJson('/api/chats');
          if (chatsResponse.status === 'OK') {
            chats = chatsResponse.chats;
          }
        } catch {}

        for (const chat of chats) {
          try {
            await initializeChatCrypto(chat, username);
          } catch (error) {
            console.error(`[CryptoManager] Failed to init crypto for chat ${chat.id}:`, error);
          }
        }

        state.initialized = true;
        return true;

      } catch (error) {
        console.error('[CryptoManager] E2E setup error:', error);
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
      } catch {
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
      const conv = state.conversations.get(parseInt(chatId));
      return conv?.isGroupChat || false;
    },

    async encryptMessage(chatId, message, counter) {
      const chatIdStr = chatId.toString();
      const conv = state.conversations.get(parseInt(chatId));
      if (!conv) throw new Error(`Conversation ${chatId} not initialized`);
      if (conv.isGroupChat) return groupCrypto.encryptMessage(chatIdStr, message);
      return directCrypto.encryptOutboundMessage(chatIdStr, message, counter);
    },

    decryptMessage(chatId, encryptedMessage) {
      const chatIdStr = chatId.toString();
      const conv = state.conversations.get(parseInt(chatId));
      if (!conv) throw new Error(`Conversation ${chatId} not initialized`);
      if (conv.isGroupChat || encryptedMessage.algorithm === 'ChaCha20-Poly1305-TBGDH') {
        return groupCrypto.decryptMessage(chatIdStr, encryptedMessage);
      }
      return directCrypto.decryptInboundMessage(chatIdStr, encryptedMessage);
    }
  };
}

// Expose on window for Playwright E2E tests
if (typeof window !== 'undefined') {
  if (!window._cryptoManagerInstance) {
    window._cryptoManagerInstance = createCryptoManager();
  }
  window.cryptoManager = window._cryptoManagerInstance;
}