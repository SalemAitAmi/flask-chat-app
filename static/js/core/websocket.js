/**
 * WebSocket connection management.
 * @module core/websocket
 */

import { appState } from './state.js';
import { cryptoManager } from '../crypto/crypto-manager.js';
import { escapeHtml } from './utils.js';

/**
 * Setup WebSocket connection for chat.
 * @param {number} chatId - Chat ID to connect to
 */
export function setupWebSocket(chatId) {
    const existingSocket = appState.getSocket();
    if (existingSocket) existingSocket.disconnect();
    
    const socket = io();
    appState.setSocket(socket);
    
    socket.on('connect', () => {
        console.log('[WebSocket] Connected');
        socket.emit('join_chat', { chat_id: chatId });
    });
    
    socket.on('new_message', async (data) => {
        if (data.chat_id === chatId) {
            await addMessageToDisplay(data);
        }
    });
    
    socket.on('group_tree_update', async (data) => {
        if (data.chat_id === chatId) {
            await handleTreeUpdate(data);
        }
    });
    
    socket.on('user_added', (data) => {
        if (data.chat_id === chatId) {
            console.log('[WebSocket] User added to chat:', data.username);
            // Could refresh participant list or show notification
        }
    });
    
    socket.on('user_removed', (data) => {
        if (data.chat_id === chatId) {
            console.log('[WebSocket] User removed from chat:', data.username);
            // Could refresh participant list or show notification
        }
    });
    
    socket.on('disconnect', () => {
        console.log('[WebSocket] Disconnected');
    });
}

/**
 * Handle group tree update from server.
 * @param {Object} data - Tree update data
 */
async function handleTreeUpdate(data) {
    console.log('[WebSocket] Received tree update for chat:', data.chat_id);
    
    try {
        const groupCrypto = cryptoManager.getGroupCrypto();
        const myKeyPair = cryptoManager.getKeyPair();
        const username = cryptoManager.getUsername();
        
        if (!myKeyPair || !username) {
            console.error('[WebSocket] Cannot process tree update - crypto not initialized');
            return;
        }
        
        // Get stored pre-key private keys if needed
        const myKeys = {
            memberId: username,
            identityPrivate: myKeyPair.privateKey
        };
        
        // Check if we need signed/one-time pre-key private keys
        if (data.tree_state?.tree?.proxyBranches?.[username]) {
            const proxy = data.tree_state.tree.proxyBranches[username];
            if (proxy.usedSignedPreKeyId) {
                const signedPriv = cryptoUtils.getStoredPrivateKey('signed', proxy.usedSignedPreKeyId);
                if (signedPriv) myKeys.signedPreKeyPrivate = signedPriv;
            }
            if (proxy.usedPreKeyId) {
                const otpPriv = cryptoUtils.getStoredPrivateKey('oneTime', proxy.usedPreKeyId);
                if (otpPriv) {
                    myKeys.oneTimePreKeyPrivate = otpPriv;
                    // Mark as used
                    cryptoUtils.removeUsedOneTimeKey(proxy.usedPreKeyId);
                }
            }
        }
        
        groupCrypto.processTreeUpdate(data.chat_id.toString(), data.tree_state, myKeys);
        console.log('[WebSocket] Tree update processed successfully');
        
    } catch (error) {
        console.error('[WebSocket] Error processing tree update:', error);
    }
}

import * as cryptoUtils from '../crypto/utils.js';

/**
 * Add new message to display.
 * @param {Object} messageData - Message data from WebSocket
 */
export async function addMessageToDisplay(messageData) {
    const container = document.getElementById('chat-container');
    if (!container) return;

    const emptyMessage = document.getElementById('empty-chat-message');
    if (emptyMessage) {
        emptyMessage.remove();
    }

    let messageText = '';
    const currentChat = appState.getCurrentChat();
    const currentUser = appState.getCurrentUser();
    
    if (messageData.encrypted_message) {
        try {
            messageText = cryptoManager.decryptMessage(currentChat, messageData.encrypted_message);
            console.log('[WebSocket] Successfully decrypted incoming message');
        } catch (error) {
            console.error('[WebSocket] Decryption error for incoming message:', error);
            messageText = '[Failed to decrypt]';
        }
    } else {
        messageText = messageData.message || '[Invalid message]';
    }

    const messageDate = new Date(messageData.timestamp * 1000);
    const today = new Date();
    const yesterday = new Date(today);
    yesterday.setDate(yesterday.getDate() - 1);
    
    let dateHeader;
    if (messageDate.toDateString() === today.toDateString()) {
        dateHeader = 'Today';
    } else if (messageDate.toDateString() === yesterday.toDateString()) {
        dateHeader = 'Yesterday';
    } else if (today - messageDate < 7 * 24 * 60 * 60 * 1000) {
        dateHeader = messageDate.toLocaleDateString(undefined, { weekday: 'long' });
    } else {
        dateHeader = messageDate.toLocaleDateString();
    }
    
    const allMessages = container.querySelectorAll('.message-item');
    let needsDateHeader = true;
    
    if (allMessages.length > 0) {
        const lastMessage = allMessages[allMessages.length - 1];
        const lastTimestamp = parseInt(lastMessage.dataset.timestamp);
        const lastMessageDate = new Date(lastTimestamp * 1000);
        
        if (lastMessageDate.toDateString() === messageDate.toDateString()) {
            needsDateHeader = false;
        }
    }
    
    if (needsDateHeader) {
        const dateDiv = document.createElement('div');
        dateDiv.className = 'flex items-center justify-center my-4';
        dateDiv.innerHTML = `<div class="bg-gray-300 text-gray-700 px-3 py-1 rounded-full text-xs font-medium date-header">${escapeHtml(dateHeader)}</div>`;
        container.appendChild(dateDiv);
    }

    const isGroupChat = cryptoManager.isGroupChat(currentChat);

    const messageDiv = document.createElement('div');
    const isOwn = messageData.sender === currentUser;
    messageDiv.className = `mb-4 message-item ${isOwn ? 'text-right' : 'text-left'}`;
    messageDiv.dataset.timestamp = messageData.timestamp;
    
    const time = messageDate.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    
    const escapedMessage = escapeHtml(messageText);
    
    messageDiv.innerHTML = `
        <div class="inline-block max-w-xs lg:max-w-md px-4 py-2 rounded-lg ${isOwn ? 'bg-blue-500 text-white' : 'bg-gray-300 text-gray-800 shadow'}" style="word-wrap: break-word; word-break: break-word; max-width: 80%; text-align: left;">
            <p style="margin: 0;">${escapedMessage}</p>
            <span class="text-xs opacity-75 block text-right mt-1">${time}</span>
        </div>
        ${!isOwn && isGroupChat ? `<div class="text-xs text-gray-400 mt-1">${escapeHtml(messageData.sender)}</div>` : ''}
    `;
    
    container.appendChild(messageDiv);
    container.scrollTop = container.scrollHeight;
}