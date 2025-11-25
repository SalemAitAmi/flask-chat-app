/**
 * Individual chat page functionality.
 * @module core/chat
 */

import { appState } from './state.js';
import { showMessage, groupMessagesByDate, escapeHtml } from './utils.js';
import { cryptoManager } from '../crypto/crypto-manager.js';
import { setupWebSocket } from './websocket.js';

/**
 * Initialize chat page.
 * Invokes: GET /api/chat, cryptoManager.initialize(), setupWebSocket()
 * Side effects: Loads messages, sets up message form, WebSocket connection
 */
export function initChatPage() {
    const chatContainer = document.getElementById('chat-container');
    if (!chatContainer) return;

    const chatId = window.location.pathname.split('/').pop();
    if (chatId && !isNaN(chatId)) {
        appState.setCurrentChat(parseInt(chatId));
        initializeChatView(parseInt(chatId));
    }
}

async function initializeChatView(chatId) {
    const username = window.chatData?.username;
    
    if (!username) {
        showMessage("User session not found. Please login again.", true);
        window.location.href = '/login';
        return;
    }
    
    appState.setCurrentUser(username);
    console.log('[Chat] Initializing chat page for user:', username, 'chat:', chatId);
    
    if (!cryptoManager.isInitialized()) {
        const cryptoInit = await cryptoManager.initialize(username);
        if (!cryptoInit) {
            showMessage("E2E encryption setup required", true);
            return;
        }
    }

    if (!cryptoManager.hasConversation(chatId)) {
        const cryptoSetup = await cryptoManager.initializeConversation(chatId);
        if (!cryptoSetup) {
            showMessage("Failed to initialize chat encryption", true);
            return;
        }
    }

    await loadChatData(chatId);
    setupWebSocket(chatId);
    setupMessageForm(chatId);
}

async function loadChatData(chatId) {
    try {
        console.log('[Chat] Loading chat data for chat:', chatId);
        
        const loadingElement = document.getElementById('loading');
        if (loadingElement) {
            loadingElement.style.display = 'none';
        }
        
        let chat;
        if (window.chatData && window.chatData.chatId == chatId) {
            chat = {
                messages: window.chatData.messages,
                participants: window.chatData.participants,
                type: window.chatData.participants.length > 2 ? 'group' : 'direct'
            };
        } else {
            const response = await fetch(`/api/chat/${chatId}`);
            const data = await response.json();
            
            if (data.status === 'OK') {
                chat = data.chat;
            } else {
                throw new Error(data.message || 'Failed to load chat');
            }
        }
        
        console.log('[Chat] Chat has', chat.messages ? chat.messages.length : 0, 'messages');
        
        const isGroupChat = cryptoManager.isGroupChat(chatId);
        
        // Sync counter for direct chats
        if (!isGroupChat && chat.messages && chat.messages.length > 0) {
            let highestCounter = 0;
            for (const msg of chat.messages) {
                if (msg.message) {
                    try {
                        const encryptedMsg = JSON.parse(msg.message);
                        if (encryptedMsg.counter !== undefined && encryptedMsg.counter > highestCounter) {
                            highestCounter = encryptedMsg.counter;
                        }
                    } catch (e) {
                        console.error('[Chat] Error parsing message:', e);
                    }
                }
            }
            
            const directCrypto = cryptoManager.getDirectCrypto();
            directCrypto.setCounter(chatId.toString(), highestCounter + 1);
            
            const convState = cryptoManager.getConversation(chatId);
            if (convState) {
                convState.nextCounter = highestCounter + 1;
            }
            
            console.log(`[Chat] Synced counter for chat ${chatId} to ${highestCounter + 1}`);
        }

        await displayMessages(chat.messages, chatId);
    } catch (error) {
        console.error('[Chat] Error loading chat:', error);
        showMessage('Error loading chat data', true);
    }
}

function displayMessages(messages, chatId) {
    const container = document.getElementById('chat-container');
    if (!container) return;

    container.innerHTML = '';

    if (!messages || messages.length === 0) {
        container.innerHTML = '<div id="empty-chat-message" class="flex justify-center items-center h-full text-gray-500">No messages yet. Start the conversation!</div>';
        return;
    }

    const isGroupChat = cryptoManager.isGroupChat(chatId);
    const currentUser = appState.getCurrentUser();
    console.log('[Chat] Displaying', messages.length, 'messages for', isGroupChat ? 'group' : 'direct', 'chat');
    
    let successfulDecryptions = 0;
    let failedDecryptions = 0;
    
    const messagesByDate = groupMessagesByDate(messages);
    
    for (const [dateHeader, dateMessages] of Object.entries(messagesByDate)) {
        const dateDiv = document.createElement('div');
        dateDiv.className = 'flex items-center justify-center my-4';
        dateDiv.innerHTML = `<div class="bg-gray-300 text-gray-700 px-3 py-1 rounded-full text-xs font-medium date-header">${escapeHtml(dateHeader)}</div>`;
        container.appendChild(dateDiv);
        
        for (const message of dateMessages) {
            let messageText = '';
            
            if (message.message) {
                try {
                    const encryptedMessage = JSON.parse(message.message);
                    messageText = cryptoManager.decryptMessage(chatId, encryptedMessage);
                    successfulDecryptions++;
                } catch (error) {
                    console.error('[Chat] Decryption error for message from', message.sender, ':', error);
                    messageText = '[Failed to decrypt]';
                    failedDecryptions++;
                }
            } else {
                messageText = '[Invalid message format]';
                failedDecryptions++;
            }

            const messageDiv = document.createElement('div');
            const isOwn = message.sender === currentUser;
            messageDiv.className = `mb-4 message-item ${isOwn ? 'text-right' : 'text-left'}`;
            messageDiv.dataset.timestamp = message.timestamp;
            
            const time = new Date(message.timestamp * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
            
            const escapedMessage = escapeHtml(messageText);
            
            messageDiv.innerHTML = `
                <div class="inline-block max-w-xs lg:max-w-md px-4 py-2 rounded-lg ${isOwn ? 'bg-blue-500 text-white' : 'bg-gray-300 text-gray-800 shadow'}" style="word-wrap: break-word; word-break: break-word; max-width: 80%; text-align: left;">
                    <p style="margin: 0;">${escapedMessage}</p>
                    <span class="text-xs opacity-75 block text-right mt-1">${time}</span>
                </div>
                ${!isOwn && isGroupChat ? `<div class="text-xs text-gray-400 mt-1">${escapeHtml(message.sender)}</div>` : ''}
            `;
            
            container.appendChild(messageDiv);
        }
    }

    console.log('[Chat] Decryption statistics: Success:', successfulDecryptions, 'Failed:', failedDecryptions);
    container.scrollTop = container.scrollHeight;
}

function setupMessageForm(chatId) {
    const messageForm = document.getElementById('send-form');
    const messageInput = document.getElementById('message');
    const charCounter = document.getElementById('char-counter');
    
    if (!messageForm || !messageInput) {
        console.error('[Chat] Message form elements not found');
        return;
    }

    console.log('[Chat] Setting up message form for chat', chatId);

    function autoResize() {
        messageInput.style.height = 'auto';
        messageInput.style.height = messageInput.scrollHeight + 'px';
        
        const charCount = messageInput.value.length;
        if (charCount > 400) {
            charCounter.textContent = `${charCount}/500`;
            charCounter.classList.add('opacity-100');
            charCounter.classList.remove('opacity-0');
            
            if (charCount >= 500) {
                charCounter.classList.add('text-red-500');
                charCounter.classList.remove('text-gray-400');
            } else {
                charCounter.classList.add('text-gray-400');
                charCounter.classList.remove('text-red-500');
            }
        } else {
            charCounter.classList.add('opacity-0');
            charCounter.classList.remove('opacity-100');
        }
    }

    messageInput.addEventListener('input', autoResize);

    messageForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        
        const messageText = messageInput.value.trim();
        if (!messageText) return;

        try {
            const convState = cryptoManager.getConversation(chatId);
            const isGroupChat = cryptoManager.isGroupChat(chatId);
            
            let encryptedMessage;
            let counter;
            
            if (isGroupChat) {
                // Group chat - counter is managed internally by groupCrypto
                encryptedMessage = await cryptoManager.encryptMessage(chatId, messageText, 0);
                counter = encryptedMessage.counter;
                console.log('[Chat] Encrypted group message');
            } else {
                // Direct chat
                const directCrypto = cryptoManager.getDirectCrypto();
                counter = directCrypto.getCurrentCounter(chatId.toString());
                console.log('[Chat] Encrypting direct message with counter:', counter);
                encryptedMessage = await cryptoManager.encryptMessage(chatId, messageText, counter);
            }
            
            const response = await fetch('/api/send_message', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    chat_id: chatId,
                    encrypted_message: encryptedMessage,
                    message_counter: counter,
                    is_group: isGroupChat
                })
            });
            
            const data = await response.json();
            if (data.status === 'OK') {
                if (!isGroupChat) {
                    const directCrypto = cryptoManager.getDirectCrypto();
                    directCrypto.incrementCounter(chatId.toString());
                    
                    if (convState) {
                        convState.nextCounter = counter + 1;
                    }
                }
                messageInput.value = '';
                autoResize();
                console.log('[Chat] Message sent successfully');
            } else {
                showMessage('Error sending message: ' + data.message, true);
            }
        } catch (error) {
            console.error('[Chat] Error sending message:', error);
            showMessage('Error sending message: ' + error.message, true);
        }
    });

    messageInput.addEventListener('keypress', (e) => {
        if (e.key === 'Enter' && !e.shiftKey) {
            e.preventDefault();
            messageForm.dispatchEvent(new Event('submit'));
        }
    });
}