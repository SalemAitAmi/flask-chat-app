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
        console.log('[DEBUG] WebSocket connected');
        socket.emit('join_chat', { chat_id: chatId });
    });
    
    socket.on('new_message', async (data) => {
        if (data.chat_id === chatId) {
            await addMessageToDisplay(data);
        }
    });
    
    socket.on('disconnect', () => {
        console.log('[DEBUG] WebSocket disconnected');
    });
}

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
            const directCrypto = cryptoManager.getDirectCrypto();
            messageText = await directCrypto.decryptInboundMessage(currentChat.toString(), messageData.encrypted_message);
            console.log('[DEBUG] Successfully decrypted incoming message');
        } catch (error) {
            console.error('[DEBUG] Decryption error for incoming message:', error);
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

    const isGroupChat = window.chatData?.participants?.length > 2;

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