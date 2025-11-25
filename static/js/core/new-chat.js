/**
 * New chat creation functionality.
 * @module core/new-chat
 */

import { showMessage } from './utils.js';
import { cryptoManager } from '../crypto/crypto-manager.js';

/**
 * Initialize new chat form.
 * Invokes: POST /api/create_chat
 * Side effects: Creates chat, redirects to chat page
 */
export function initNewChatForm() {
    const newChatForm = document.getElementById('new-chat-form');
    if (!newChatForm) return;

    setupNewChatForm();
}

function setupNewChatForm() {
    const form = document.getElementById('new-chat-form');
    const recipientInput = document.getElementById('recipient-input');
    const recipientContainer = document.getElementById('recipient-container');
    
    if (!form || !recipientInput || !recipientContainer) return;
    
    recipientContainer.classList.remove('hidden');
    
    const selectedRecipients = [];
    
    function addRecipientChip(username) {
        if (selectedRecipients.includes(username)) return;
        
        // Check max participants (16 total including self)
        if (selectedRecipients.length >= 15) {
            showMessage('Maximum 16 participants allowed in a group', true);
            return;
        }
        
        const chip = document.createElement('div');
        chip.className = 'bg-blue-500 text-white px-2 py-1 rounded-md flex items-center mr-2 mb-1';
        chip.innerHTML = `
            <span>${username}</span>
            <button type="button" class="ml-1 focus:outline-none" data-username="${username}">
                <svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12"></path>
                </svg>
            </button>
        `;
        
        const removeBtn = chip.querySelector('button');
        removeBtn.addEventListener('click', () => {
            chip.remove();
            const index = selectedRecipients.indexOf(username);
            if (index > -1) selectedRecipients.splice(index, 1);
            updateRecipientHint();
        });
        
        recipientContainer.appendChild(chip);
        selectedRecipients.push(username);
        updateRecipientHint();
    }
    
    function updateRecipientHint() {
        const hint = document.getElementById('recipient-hint');
        if (hint) {
            if (selectedRecipients.length === 0) {
                hint.textContent = 'Type usernames and press space to add them. You can add multiple users to create a group chat.';
            } else if (selectedRecipients.length === 1) {
                hint.textContent = 'Add more recipients to create a group chat, or submit to create a direct chat.';
            } else {
                hint.textContent = `Creating group chat with ${selectedRecipients.length} recipients (${selectedRecipients.length + 1} total including you).`;
            }
        }
    }
    
    recipientInput.addEventListener('keydown', (e) => {
        if (e.key === ' ' || e.key === 'Enter') {
            e.preventDefault();
            const username = recipientInput.value.trim();
            if (username) {
                addRecipientChip(username);
                recipientInput.value = '';
            }
        }
    });
    
    form.addEventListener('submit', async (e) => {
        e.preventDefault();
        
        const finalUsername = recipientInput.value.trim();
        if (finalUsername) {
            addRecipientChip(finalUsername);
            recipientInput.value = '';
        }
        
        if (selectedRecipients.length === 0) {
            showMessage('Please add at least one recipient', true);
            return;
        }
        
        const submitBtn = form.querySelector('button[type="submit"]');
        const originalText = submitBtn.textContent;
        submitBtn.disabled = true;
        submitBtn.textContent = 'Creating...';
        
        try {
            const isGroupChat = selectedRecipients.length > 1;
            console.log(`[NewChat] Creating ${isGroupChat ? 'group' : 'direct'} chat with:`, selectedRecipients);
            
            const chatId = await createChat(selectedRecipients, isGroupChat);
            window.location.href = `/chat/${chatId}`;
        } catch (error) {
            console.error('[NewChat] Error creating chat:', error);
            showMessage('Error creating chat: ' + error.message, true);
            submitBtn.disabled = false;
            submitBtn.textContent = originalText;
        }
    });
}

/**
 * Create chat (direct or group).
 * @param {Array<string>} participantUsernames - Usernames to include
 * @param {boolean} isGroupChat - Whether this is a group chat
 * @returns {Promise<number>} Created chat ID
 */
async function createChat(participantUsernames, isGroupChat = false) {
    console.log(`[NewChat] Creating ${isGroupChat ? 'group' : 'direct'} chat with participants:`, participantUsernames);
    
    try {
        // Create the chat on server
        const createResponse = await fetch('/api/create_chat', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                participants: participantUsernames,
                is_group: isGroupChat
            })
        });
        
        const createData = await createResponse.json();
        if (createData.status !== 'OK') {
            throw new Error('Failed to create chat: ' + createData.message);
        }
        
        const chatId = createData.chat_id;
        console.log('[NewChat] Chat created with ID:', chatId);
        
        // Initialize encryption for the new chat
        if (isGroupChat) {
            // For group chats, we need to initialize TBGDH
            await initializeGroupChatEncryption(chatId, participantUsernames);
        }
        // Direct chats are initialized lazily when first accessed
        
        return chatId;
    } catch (error) {
        console.error('[NewChat] Error creating chat:', error);
        throw error;
    }
}

/**
 * Initialize group chat encryption with TBGDH.
 * @param {number} chatId - Chat ID
 * @param {Array<string>} participantUsernames - Other participants
 */
async function initializeGroupChatEncryption(chatId, participantUsernames) {
    console.log('[NewChat] Initializing group encryption for chat:', chatId);
    
    const currentUsername = cryptoManager.getUsername();
    const myKeyPair = cryptoManager.getKeyPair();
    
    if (!myKeyPair) {
        throw new Error('Crypto not initialized');
    }
    
    // Fetch public key bundles for all participants
    const members = [{
        id: currentUsername,
        publicKey: myKeyPair.publicKey,
        privateKey: myKeyPair.privateKey
    }];
    
    const preKeyBundles = new Map();
    
    for (const username of participantUsernames) {
        try {
            const response = await fetch(`/api/e2e/public_key/${username}`);
            const data = await response.json();
            
            if (data.status === 'OK' && data.public_key_bundle) {
                const bundle = data.public_key_bundle;
                const publicKey = cryptoUtils.hexToBytes(bundle.identity_key);
                
                members.push({
                    id: username,
                    publicKey: publicKey,
                    privateKey: null // We don't have their private keys
                });
                
                // Store pre-key bundle for proxy creation
                if (bundle.signed_pre_key || bundle.one_time_pre_keys?.length > 0) {
                    preKeyBundles.set(username, bundle);
                }
            } else {
                console.warn(`[NewChat] Could not get public key for ${username}`);
            }
        } catch (error) {
            console.error(`[NewChat] Error fetching public key for ${username}:`, error);
        }
    }
    
    // Initialize the group through crypto manager
    const groupCrypto = cryptoManager.getGroupCrypto();
    const result = await groupCrypto.initializeGroup(
        chatId.toString(),
        members,
        myKeyPair,
        preKeyBundles
    );
    
    if (!result.success) {
        throw new Error('Failed to initialize group encryption');
    }
    
    // Upload tree state to server for other participants
    const treeState = groupCrypto.getTreeState(chatId.toString());
    await uploadGroupTreeState(chatId, treeState);
    
    console.log('[NewChat] Group encryption initialized successfully');
}

/**
 * Upload group tree state to server.
 * @param {number} chatId
 * @param {Object} treeState
 */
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
            console.error('[NewChat] Failed to upload tree state:', data.message);
        }
    } catch (error) {
        console.error('[NewChat] Error uploading tree state:', error);
    }
}

// Import cryptoUtils for hex conversion
import * as cryptoUtils from '../crypto/utils.js';