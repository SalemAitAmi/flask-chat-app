/**
 * Chat list/selection page functionality.
 * @module core/chat-list
 */

import { appState } from './state.js';
import { showMessage } from './utils.js';
import { cryptoManager } from '../crypto/crypto-manager.js';

/**
 * Initialize chat list page.
 * Invokes: GET /api/chats, cryptoManager.initialize()
 */
export function initChatListPage() {
    const chatListContainer = document.getElementById('chat-list-container');
    if (!chatListContainer) return;

    const usernameElement = document.querySelector('[data-username]');
    if (usernameElement) {
        const username = usernameElement.dataset.username;
        appState.setCurrentUser(username);
        cryptoManager.initialize(username).then(success => {
            if (success) {
                loadChatList();
            } else {
                showMessage('Failed to initialize encryption', true);
            }
        });
    }
}

async function loadChatList() {
    try {
        const response = await fetch('/api/chats');
        const data = await response.json();
        
        if (data.status === 'OK') {
            displayChatList(data.chats);
        } else {
            showMessage('Error loading chats: ' + data.message, true);
        }
    } catch (error) {
        console.error('Error loading chats:', error);
        showMessage('Error loading chats', true);
    }
}

function displayChatList(chats) {
    const container = document.getElementById('chat-list-container');
    if (!container) return;

    const currentUser = cryptoManager.getUsername();
    const conversations = cryptoManager.getAllConversations();

    if (chats.length === 0) {
        container.innerHTML = `
            <div class="text-center py-8">
                <p class="text-gray-400">No chats yet. Create a new chat to get started!</p>
            </div>
        `;
        return;
    }

    const chatHTML = chats.map((chat) => {
        let chatName;
        
        if (chat.type === 'group') {
            if (chat.name) {
                chatName = chat.name;
            } else {
                const otherParticipants = chat.participants
                    .filter(p => p.username !== currentUser)
                    .map(p => p.username)
                    .sort();
                
                if (otherParticipants.length === 0) {
                    chatName = 'Empty Group';
                } else {
                    const memberList = otherParticipants.join(', ');
                    chatName = memberList.length > 40 
                        ? memberList.substring(0, 37) + '...' 
                        : memberList;
                }
            }
        } else {
            chatName = chat.participants.find(p => p.username !== currentUser)?.username || 'Unknown';
        }
        
        let lastMessageText = 'No messages yet';
        const conversationData = conversations.get(chat.id);
        if (conversationData && conversationData.lastMessage) {
            lastMessageText = conversationData.lastMessage;
        }

        const truncatedMessage = lastMessageText.length > 50 ? 
                                lastMessageText.substring(0, 47) + '...' : 
                                lastMessageText;

        let timeAgo = '';
        if (chat.last_message) {
            const messageDate = new Date(chat.last_message.timestamp * 1000);
            const now = new Date();
            const diffMs = now - messageDate;
            const diffSec = Math.floor(diffMs / 1000);
            const diffMin = Math.floor(diffSec / 60);
            const diffHour = Math.floor(diffMin / 60);
            const diffDay = Math.floor(diffHour / 24);
            const diffMonth = Math.floor(diffDay / 30);
            const diffYear = Math.floor(diffDay / 365);
            
            if (diffSec < 60) timeAgo = 'just now';
            else if (diffMin < 60) timeAgo = `${diffMin}m ago`;
            else if (diffHour < 24) timeAgo = `${diffHour}h ago`;
            else if (diffDay < 30) timeAgo = `${diffDay}d ago`;
            else if (diffMonth < 12) timeAgo = `${diffMonth}mo ago`;
            else timeAgo = `${diffYear}y ago`;
        }

        return `
            <a href="/chat/${chat.id}" class="block bg-white hover:bg-gray-100 rounded-lg p-4 transition-colors border border-gray-200">
                <div class="flex justify-between items-start">
                    <div class="flex-1 min-w-0">
                        <h3 class="font-semibold text-gray-800 truncate">
                            ${chatName}
                            ${chat.type === 'group' ? '<span class="ml-2 text-xs bg-blue-100 text-blue-800 px-2 py-1 rounded">Group</span>' : ''}
                        </h3>
                        <p class="text-gray-500 text-sm mt-1 truncate">${truncatedMessage}</p>
                    </div>
                    <span class="text-gray-400 text-xs ml-2 flex-shrink-0">${timeAgo}</span>
                </div>
            </a>
        `;
    }).join('');

    container.innerHTML = `
        <div class="divide-y divide-gray-200">
            ${chatHTML}
        </div>
    `;
}