/**
 * Centralized crypto management with private state.
 * Uses closure pattern to avoid global state exposure.
 * @module crypto/crypto-manager
 */

import { DirectChatCrypto } from './direct.js';
import { GroupChatCrypto } from './group.js';
import * as cryptoUtils from './utils.js';
import { promptForPassphrase } from '../core/modals.js';

/**
 * Creates a crypto manager with private encapsulated state.
 * Invokes: GET /api/e2e/passphrase_salt, GET /api/e2e/public_key, GET /api/chats, GET /api/e2e/chat_nonce
 * @returns {Object} Crypto manager API
 */
function createCryptoManager() {
    const directCrypto = new DirectChatCrypto();
    const groupCrypto = new GroupChatCrypto();
    
    const state = {
        initialized: false,
        keyPair: null,
        conversations: new Map(),
        username: null
    };

    function showMessage(message, isError = false) {
        const alertDiv = document.createElement('div');
        alertDiv.className = `fixed top-4 right-4 p-4 rounded-md z-50 ${isError ? 'bg-red-600' : 'bg-green-600'} text-white`;
        alertDiv.textContent = message;
        document.body.appendChild(alertDiv);
        setTimeout(() => {
            document.body.removeChild(alertDiv);
        }, 3000);
    }

    async function initializeDirectChatCrypto(chat, username) {
        console.log('[CryptoManager] Initializing direct chat', chat.id);
        
        const nonceResponse = await fetch(`/api/e2e/chat_nonce/${chat.id}`);
        if (nonceResponse.status !== 200) {
            console.error('[CryptoManager] Failed to get nonce for chat', chat.id);
            return null;
        }
        
        const nonceData = await nonceResponse.json();
        if (nonceData.status !== 'OK') {
            console.error('[CryptoManager] Invalid nonce response for chat', chat.id);
            return null;
        }
        
        const nonce = cryptoUtils.base64ToArrayBuffer(nonceData.salt_nonce);
        
        const otherParticipant = chat.participants.find(p => p.username !== username);
        if (!otherParticipant) {
            console.error('[CryptoManager] Could not find other participant in direct chat', chat.id);
            return null;
        }
        
        console.log('[CryptoManager] Other participant in direct chat:', otherParticipant.username);
        
        const masterSeed = await directCrypto.setupDirectChatCrypto(state.keyPair, otherParticipant.username, chat.id, nonce);
        console.log('[CryptoManager] Direct chat master seed derived for chat', chat.id);
        
        let highestCounter = 0;
        if (chat.messages && chat.messages.length > 0) {
            for (const msg of chat.messages) {
                if (msg.message) {
                    try {
                        const encryptedMsg = JSON.parse(msg.message);
                        if (encryptedMsg.counter !== undefined && encryptedMsg.counter > highestCounter) {
                            highestCounter = encryptedMsg.counter;
                        }
                    } catch (e) {
                        // Ignore parse errors
                    }
                }
            }
        }
        
        directCrypto.initializeConversation(chat.id.toString(), masterSeed);
        
        let lastMessageDecrypted = null;
        if (chat.last_message && chat.last_message.message) {
            try {
                const encryptedMessage = JSON.parse(chat.last_message.message);
                lastMessageDecrypted = directCrypto.decryptInboundMessage(chat.id.toString(), encryptedMessage);
            } catch (error) {
                console.error('[CryptoManager] Error decrypting last message for chat', chat.id, error);
                lastMessageDecrypted = '[Failed to decrypt]';
            }
        }
        
        const conversationData = {
            masterSeed: masterSeed,
            lastMessage: lastMessageDecrypted,
            nonce: nonce,
            isGroupChat: false,
            otherParticipant: otherParticipant.username,
            nextCounter: highestCounter + 1
        };
        
        state.conversations.set(chat.id, conversationData);
        
        console.log(`[CryptoManager] Initialized crypto for direct chat ${chat.id}`);
        return conversationData;
    }

    async function initializeGroupChatCrypto(chat, username) {
        console.log('[CryptoManager] Initializing group chat', chat.id);
        
        try {
            // Try to fetch existing tree state from server
            const treeStateResponse = await fetch(`/api/group/tree_state/${chat.id}`);
            let treeState = null;
            
            if (treeStateResponse.status === 200) {
                const treeData = await treeStateResponse.json();
                if (treeData.status === 'OK' && treeData.tree_state) {
                    treeState = treeData.tree_state;
                    console.log('[CryptoManager] Retrieved existing tree state for chat', chat.id);
                }
            }
            
            //  Build member list from participants
            const members = [];
            const preKeyBundles = new Map();
            
            for (const participant of chat.participants) {
                if (participant.username === username) {
                    // Current user - we have private key
                    members.push({
                        id: participant.username,
                        publicKey: state.keyPair.publicKey,
                        privateKey: state.keyPair.privateKey
                    });
                } else {
                    // Other participants - fetch their public keys
                    try {
                        const pkResponse = await fetch(`/api/e2e/public_key/${participant.username}`);
                        if (pkResponse.status === 200) {
                            const pkData = await pkResponse.json();
                            if (pkData.status === 'OK' && pkData.public_key_bundle) {
                                const bundle = pkData.public_key_bundle;
                                const publicKey = cryptoUtils.hexToBytes(bundle.identity_key);
                                
                                members.push({
                                    id: participant.username,
                                    publicKey: publicKey,
                                    privateKey: null
                                });
                                
                                // Store pre-key bundle
                                if (bundle.signed_pre_key || bundle.one_time_pre_keys?.length > 0) {
                                    preKeyBundles.set(participant.username, bundle);
                                }
                            }
                        }
                    } catch (error) {
                        console.error(`[CryptoManager] Error fetching key for ${participant.username}:`, error);
                    }
                }
            }
            
            if (treeState) {
                // Join existing group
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
                // Initialize new group (we're the creator or first to set up encryption)
                await groupCrypto.initializeGroup(
                    chat.id.toString(),
                    members,
                    state.keyPair,
                    preKeyBundles
                );
                
                // Upload tree state for others
                const newTreeState = groupCrypto.getTreeState(chat.id.toString());
                await uploadGroupTreeState(chat.id, newTreeState);
            }
            
            // Track highest message counter
            let highestCounter = 0;
            if (chat.messages && chat.messages.length > 0) {
                for (const msg of chat.messages) {
                    if (msg.message) {
                        try {
                            const encryptedMsg = JSON.parse(msg.message);
                            if (encryptedMsg.counter !== undefined && encryptedMsg.counter > highestCounter) {
                                highestCounter = encryptedMsg.counter;
                            }
                        } catch (e) {
                            // Ignore parse errors
                        }
                    }
                }
            }
            
            const conversationData = {
                isGroupChat: true,
                participants: chat.participants.map(p => p.username),
                nextCounter: highestCounter + 1,
                lastMessage: null
            };
            
            state.conversations.set(chat.id, conversationData);
            
            console.log(`[CryptoManager] Initialized crypto for group chat ${chat.id}`);
            return conversationData;
            
        } catch (error) {
            console.error('[CryptoManager] Error initializing group chat crypto:', error);
            return null;
        }
    }

    async function uploadGroupTreeState(chatId, treeState) {
        try {
            const response = await fetch('/api/group/tree_state', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    chat_id: chatId,
                    tree_state: treeState
                })
            });
            
            const data = await response.json();
            if (data.status !== 'OK') {
                console.error('[CryptoManager] Failed to upload tree state:', data.message);
            }
        } catch (error) {
            console.error('[CryptoManager] Error uploading tree state:', error);
        }
    }

    async function initializeChatCrypto(chat, username) {
        console.log('[CryptoManager] Initializing chat', chat.id, 'with', chat.participants.length, 'participants');
        
        const isGroupChat = chat.participants.length > 2 || chat.type === 'group';
        
        if (isGroupChat) {
            return await initializeGroupChatCrypto(chat, username);
        } else {
            return await initializeDirectChatCrypto(chat, username);
        }
    }

    return {
        async initialize(username) {
            console.log('[CryptoManager] initCrypto called for user:', username);
            
            if (!username) {
                console.error('[CryptoManager] initCrypto called with null/undefined username');
                return false;
            }

            if (state.initialized) {
                console.log('[CryptoManager] Crypto already initialized');
                return true;
            }
            
            try {
                let passphrase = cryptoUtils.getStoredE2EPassphrase();
                
                if (!passphrase) {
                    passphrase = await promptForPassphrase();
                    if (!passphrase) {
                        showMessage("E2E encryption setup cancelled", true);
                        return false;
                    }
                }

                const saltResponse = await fetch(`/api/e2e/passphrase_salt/${username}`);
                const publicKeyResponse = await fetch(`/api/e2e/public_key/${username}`);
                
                if (saltResponse.status !== 200 || publicKeyResponse.status !== 200) {
                    showMessage("E2E encryption not set up. Please register again.", true);
                    return false;
                }

                const saltData = await saltResponse.json();
                const publicKeyData = await publicKeyResponse.json();
                
                const salt = cryptoUtils.base64ToArrayBuffer(saltData.passphrase_salt);
                
                const isValid = directCrypto.validatePassphraseWithPublicKey(
                    passphrase, 
                    salt, 
                    publicKeyData.public_key_bundle
                );
                
                if (!isValid) {
                    cryptoUtils.clearStoredE2EPassphrase();
                    showMessage("Invalid passphrase. Please try again.", true);
                    return await this.initialize(username);
                }

                const keyPair = cryptoUtils.deriveKeyPairFromPassphrase(passphrase, salt);
                state.keyPair = keyPair;
                state.username = username;
                cryptoUtils.storeE2EPassphrase(passphrase);

                console.log('[CryptoManager] User keypair derived successfully');

                const chatsResponse = await fetch('/api/chats');
                if (chatsResponse.status !== 200) {
                    throw new Error('Failed to fetch chats');
                }

                const chatsData = await chatsResponse.json();
                if (chatsData.status !== 'OK') {
                    throw new Error('Failed to fetch chats');
                }

                console.log('[CryptoManager] Found', chatsData.chats.length, 'chats for user');

                for (const chat of chatsData.chats) {
                    try {
                        await initializeChatCrypto(chat, username);
                    } catch (error) {
                        console.error(`[CryptoManager] Failed to initialize crypto for chat ${chat.id}:`, error);
                    }
                }

                state.initialized = true;
                console.log('[CryptoManager] E2E encryption initialized successfully');
                return true;

            } catch (error) {
                console.error('[CryptoManager] E2E setup error:', error);
                showMessage("Error setting up E2E encryption: " + error.message, true);
                return false;
            }
        },

        async initializeConversation(chatId) {
            console.log('[CryptoManager] initializeConversationCrypto called for chat:', chatId);
            
            if (state.conversations.has(chatId)) {
                console.log('[CryptoManager] Conversation', chatId, 'already initialized');
                return true;
            }

            if (!state.initialized || !state.keyPair) {
                console.error('[CryptoManager] Crypto not initialized');
                return false;
            }

            try {
                const chatResponse = await fetch(`/api/chat/${chatId}`);
                if (chatResponse.status !== 200) return false;
                
                const chatData = await chatResponse.json();
                if (chatData.status !== 'OK') return false;

                const chat = chatData.chat;
                await initializeChatCrypto(chat, state.username);
                
                return true;
            } catch (error) {
                console.error('[CryptoManager] Conversation crypto initialization error:', error);
                return false;
            }
        },

        isInitialized() {
            return state.initialized;
        },

        hasConversation(chatId) {
            return state.conversations.has(chatId);
        },

        getConversation(chatId) {
            return state.conversations.get(chatId);
        },

        getAllConversations() {
            return state.conversations;
        },

        getDirectCrypto() {
            return directCrypto;
        },

        getGroupCrypto() {
            return groupCrypto;
        },

        getKeyPair() {
            return state.keyPair;
        },

        getUsername() {
            return state.username;
        },

        /**
         * Check if a chat is a group chat.
         * @param {number|string} chatId
         * @returns {boolean}
         */
        isGroupChat(chatId) {
            const conv = state.conversations.get(parseInt(chatId));
            return conv?.isGroupChat || false;
        },

        /**
         * Encrypt a message for a chat (handles both direct and group).
         * @param {number|string} chatId
         * @param {string} message
         * @param {number} counter
         * @returns {Object} Encrypted message
         */
        async encryptMessage(chatId, message, counter) {
            const chatIdStr = chatId.toString();
            const conv = state.conversations.get(parseInt(chatId));
            
            if (!conv) {
                throw new Error(`Conversation ${chatId} not initialized`);
            }
            
            if (conv.isGroupChat) {
                return groupCrypto.encryptMessage(chatIdStr, message);
            } else {
                return directCrypto.encryptOutboundMessage(chatIdStr, message, counter);
            }
        },

        /**
         * Decrypt a message from a chat (handles both direct and group).
         * @param {number|string} chatId
         * @param {Object} encryptedMessage
         * @returns {string} Decrypted message
         */
        decryptMessage(chatId, encryptedMessage) {
            const chatIdStr = chatId.toString();
            const conv = state.conversations.get(parseInt(chatId));
            
            if (!conv) {
                throw new Error(`Conversation ${chatId} not initialized`);
            }
            
            if (conv.isGroupChat || encryptedMessage.algorithm === 'ChaCha20-Poly1305-TBGDH') {
                return groupCrypto.decryptMessage(chatIdStr, encryptedMessage);
            } else {
                return directCrypto.decryptInboundMessage(chatIdStr, encryptedMessage);
            }
        }
    };
}

export const cryptoManager = createCryptoManager();

if (typeof window !== 'undefined') {
    window.cryptoManager = cryptoManager;
}