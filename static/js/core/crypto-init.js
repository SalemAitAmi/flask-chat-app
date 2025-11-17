/**
 * E2E encryption initialization and setup.
 * @module core/crypto-init
 */

import { getCryptoState } from './state.js';
import { showMessage, promptForPassphrase } from './utils.js';
import * as cryptoUtils from '../crypto/utils.js';
import { DirectChatCrypto } from '../crypto/direct.js';

const directCrypto = new DirectChatCrypto();

/**
 * Initialize E2E encryption for user.
 * Invokes: GET /api/e2e/passphrase_salt/{username}, GET /api/e2e/public_key/{username}, GET /api/chats
 * @param {string} username - Username to initialize crypto for
 * @returns {Promise<boolean>} True if successful
 */
export async function initCrypto(username) {
    console.log('[DEBUG] initCrypto called for user:', username);
    
    if (!username) {
        console.error('initCrypto called with null/undefined username');
        return false;
    }

    const cryptoState = getCryptoState();
    if (cryptoState.initialized) {
        console.log('Crypto already initialized');
        return true;
    }
    
    try {
        let passphrase = cryptoUtils.getStoredE2EPassphrase();
        
        if (!passphrase) {
            passphrase = await promptForPassphrase("Enter your E2E passphrase to unlock encryption:");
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
            return await initCrypto(username);
        }

        const keyPair = cryptoUtils.deriveKeyPairFromPassphrase(passphrase, salt);
        cryptoState.keyPair = keyPair;
        cryptoUtils.storeE2EPassphrase(passphrase);

        console.log('[DEBUG] User keypair derived successfully');

        const chatsResponse = await fetch('/api/chats');
        if (chatsResponse.status !== 200) {
            throw new Error('Failed to fetch chats');
        }

        const chatsData = await chatsResponse.json();
        if (chatsData.status !== 'OK') {
            throw new Error('Failed to fetch chats');
        }

        console.log('[DEBUG] Found', chatsData.chats.length, 'chats for user');

        for (const chat of chatsData.chats) {
            try {
                await initializeChatCrypto(chat, username, keyPair, cryptoState);
            } catch (error) {
                console.error(`[DEBUG] Failed to initialize crypto for chat ${chat.id}:`, error);
            }
        }

        cryptoState.initialized = true;
        cryptoState.directCrypto = directCrypto;
        console.log('[DEBUG] E2E encryption initialized successfully');
        return true;

    } catch (error) {
        console.error('[DEBUG] E2E setup error:', error);
        showMessage("Error setting up E2E encryption: " + error.message, true);
        return false;
    }
}

async function initializeChatCrypto(chat, username, keyPair, cryptoState) {
    console.log('[DEBUG] Initializing chat', chat.id, 'with', chat.participants.length, 'participants');
    
    const isGroupChat = chat.participants.length > 2;
    
    if (isGroupChat) {
        console.warn('[DEBUG] Skipping group chat', chat.id, '- group encryption not yet implemented');
        return;
    }
    
    console.log('[DEBUG] Processing direct chat', chat.id);
    
    const nonceResponse = await fetch(`/api/e2e/chat_nonce/${chat.id}`);
    if (nonceResponse.status !== 200) {
        console.error('[DEBUG] Failed to get nonce for chat', chat.id);
        return;
    }
    
    const nonceData = await nonceResponse.json();
    if (nonceData.status !== 'OK') {
        console.error('[DEBUG] Invalid nonce response for chat', chat.id);
        return;
    }
    
    const nonce = cryptoUtils.base64ToArrayBuffer(nonceData.salt_nonce);
    
    const otherParticipant = chat.participants.find(p => p.username !== username);
    if (!otherParticipant) {
        console.error('[DEBUG] Could not find other participant in direct chat', chat.id);
        return;
    }
    
    console.log('[DEBUG] Other participant in direct chat:', otherParticipant.username);
    
    const masterSeed = await directCrypto.setupDirectChatCrypto(keyPair, otherParticipant.username, chat.id, nonce);
    console.log('[DEBUG] Direct chat master seed derived for chat', chat.id);
    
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
                    console.error('[DEBUG] Error parsing message:', e);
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
            console.log('[DEBUG] Successfully decrypted last message for chat', chat.id);
        } catch (error) {
            console.error('[DEBUG] Error decrypting last message for chat', chat.id, error);
            lastMessageDecrypted = '[Failed to decrypt]';
        }
    }
    
    cryptoState.conversations.set(chat.id, {
        masterSeed: masterSeed,
        lastMessage: lastMessageDecrypted,
        nonce: nonce,
        isGroupChat: false,
        otherParticipant: otherParticipant.username,
        nextCounter: highestCounter + 1
    });
    
    console.log(`[DEBUG] Initialized crypto for chat ${chat.id} (direct)`);
}

/**
 * Initialize conversation crypto for a specific chat.
 * Invokes: GET /api/chat/{chatId}
 * @param {number} chatId - Chat ID to initialize
 * @returns {Promise<boolean>} True if successful
 */
export async function initializeConversationCrypto(chatId) {
    console.log('[DEBUG] initializeConversationCrypto called for chat:', chatId);
    
    const cryptoState = getCryptoState();
    
    if (cryptoState.conversations.has(chatId)) {
        console.log('[DEBUG] Conversation', chatId, 'already initialized');
        return true;
    }

    if (!cryptoState.initialized || !cryptoState.keyPair) {
        console.error('[DEBUG] Crypto not initialized');
        return false;
    }

    try {
        const chatResponse = await fetch(`/api/chat/${chatId}`);
        if (chatResponse.status !== 200) return false;
        
        const chatData = await chatResponse.json();
        if (chatData.status !== 'OK') return false;

        const chat = chatData.chat;
        const currentUser = window.chatData?.username || window.currentUsername;
        
        await initializeChatCrypto(chat, currentUser, cryptoState.keyPair, cryptoState);
        
        return true;
    } catch (error) {
        console.error('[DEBUG] Conversation crypto initialization error:', error);
        return false;
    }
}

export function getDirectCrypto() {
    return directCrypto;
}