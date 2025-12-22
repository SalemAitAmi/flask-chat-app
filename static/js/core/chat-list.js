/**
 * Chat list/selection page functionality.
 * @module core/chat-list
 */

import { appState } from './state.js';
import { showMessage } from './utils.js';
import { cryptoManager } from '../crypto/crypto-manager.js';
import { processPendingPreKeyGeneration, checkAndUpdatePreKeys } from './auth.js';

// Pre-key generation status tracking
let preKeyGenerationStatus = {
    inProgress: false,
    completed: false,
    error: null
};

// Flag to prevent duplicate pre-key operations
let preKeyOperationInProgress = false;

/**
 * Initialize chat list page.
 * Invokes: GET /api/chats, cryptoManager.initialize()
 */
export function initChatListPage() {
    const chatListContainer = document.getElementById('chat-list-container');
    if (!chatListContainer) return;

    const usernameElement = document.querySelector('[data-username]');
    if (!usernameElement) {
        console.error('[ChatList] Username element not found');
        return;
    }
    
    const username = usernameElement.dataset.username;
    if (!username) {
        console.error('[ChatList] Username is empty');
        showMessage('Session error. Please log in again.', true);
        window.location.href = '/login';
        return;
    }
    
    console.log('[ChatList] Initializing for user:', username);
    appState.setCurrentUser(username);
    
    // Disable interactive buttons during initialization
    setButtonsDisabled(true);
    
    // Set data attribute for test synchronization
    document.body.setAttribute('data-crypto-initializing', 'true');
    
    // Check for pending pre-key generation and show banner if needed
    const hasPendingGeneration = sessionStorage.getItem('pending_prekey_generation') !== null;
    if (hasPendingGeneration) {
        preKeyGenerationStatus.inProgress = true;
        preKeyOperationInProgress = true;
        showPreKeyGenerationBanner();
    }
    
    // Initialize crypto and load chats
    initializeChatListAsync(username);
}

/**
 * Check if crypto is fully initialized and ready.
 * This is the primary method tests should use to determine readiness.
 */
export function isCryptoReady() {
    return cryptoManager.isInitialized() && 
           !document.body.hasAttribute('data-crypto-initializing') &&
           !preKeyOperationInProgress;
}

/**
 * Enable or disable interactive buttons with visual feedback.
 */
function setButtonsDisabled(disabled) {
    // Find all "New Chat" buttons (there might be multiple)
    const newChatLinks = document.querySelectorAll('a[href="/new_chat"]');
    const logoutLink = document.querySelector('a[href="/logout"]');
    
    newChatLinks.forEach(newChatLink => {
        if (disabled) {
            newChatLink.classList.add('opacity-50', 'pointer-events-none', 'cursor-not-allowed');
            newChatLink.classList.remove('hover:bg-blue-600');
            // Add a data attribute for testing
            newChatLink.setAttribute('data-disabled', 'true');
        } else {
            newChatLink.classList.remove('opacity-50', 'pointer-events-none', 'cursor-not-allowed');
            newChatLink.classList.add('hover:bg-blue-600');
            newChatLink.removeAttribute('data-disabled');
        }
    });
    
    if (logoutLink) {
        if (disabled) {
            logoutLink.classList.add('opacity-50', 'pointer-events-none', 'cursor-not-allowed');
            logoutLink.classList.remove('hover:bg-gray-700');
            logoutLink.setAttribute('data-disabled', 'true');
        } else {
            logoutLink.classList.remove('opacity-50', 'pointer-events-none', 'cursor-not-allowed');
            logoutLink.classList.add('hover:bg-gray-700');
            logoutLink.removeAttribute('data-disabled');
        }
    }
}

/**
 * Async initialization that doesn't block page render.
 */
async function initializeChatListAsync(username) {
    try {
        // Check for pending pre-key generation from registration FIRST
        const hasPendingGeneration = sessionStorage.getItem('pending_prekey_generation') !== null;
        
        if (hasPendingGeneration && !preKeyOperationInProgress) {
            preKeyOperationInProgress = true;
            preKeyGenerationStatus.inProgress = true;
            updatePreKeyBanner();
        }
        
        // Process pending generation in background (don't await, but track completion)
        let pendingGenerationComplete = false;
        if (hasPendingGeneration) {
            processPendingPreKeyGeneration()
                .then(success => {
                    preKeyGenerationStatus.inProgress = false;
                    preKeyGenerationStatus.completed = success;
                    preKeyOperationInProgress = false;
                    pendingGenerationComplete = true;
                    
                    if (!success) {
                        preKeyGenerationStatus.error = 'Pre-key generation may have failed. Keys will be regenerated on next login.';
                    }
                    updatePreKeyBanner();
                    
                    // Hide banner after a delay on success
                    if (success) {
                        setTimeout(() => {
                            hidePreKeyBanner();
                            // Enable buttons if crypto is also done
                            if (cryptoManager.isInitialized()) {
                                setButtonsDisabled(false);
                            }
                        }, 3000);
                    } else {
                        // Enable buttons on error
                        if (cryptoManager.isInitialized()) {
                            setButtonsDisabled(false);
                        }
                    }
                    
                    return success;
                })
                .catch(error => {
                    console.error('[ChatList] Pre-key generation error:', error);
                    preKeyGenerationStatus.inProgress = false;
                    preKeyGenerationStatus.error = error.message;
                    preKeyOperationInProgress = false;
                    pendingGenerationComplete = true;
                    updatePreKeyBanner();
                    
                    // Enable buttons on error
                    if (cryptoManager.isInitialized()) {
                        setButtonsDisabled(false);
                    }
                    return false;
                });
        }
        
        // Initialize crypto manager
        console.log('[ChatList] Initializing crypto manager for:', username);
        const success = await cryptoManager.initialize(username);
        
        // Hide loading indicator
        const loadingEl = document.getElementById('chat-list-loading');
        if (loadingEl) {
            loadingEl.remove();
        }
        
        if (success) {
            loadChatList();
            
            // Only check for pre-key updates if:
            // 1. No pending generation from registration
            // 2. No pre-key operation currently in progress
            if (!hasPendingGeneration && !preKeyOperationInProgress) {
                // Wait a moment to ensure any pending operations are tracked
                setTimeout(() => {
                    if (!preKeyOperationInProgress) {
                        preKeyOperationInProgress = true;
                        checkAndUpdatePreKeys(username)
                            .catch(err => {
                                console.error('[ChatList] Background pre-key check failed:', err);
                            })
                            .finally(() => {
                                preKeyOperationInProgress = false;
                            });
                    }
                }, 500);
            }
            
            // Wait for pending generation to complete before enabling buttons
            if (hasPendingGeneration) {
                // Poll for completion (max 10 seconds)
                let pollCount = 0;
                const pollInterval = setInterval(() => {
                    pollCount++;
                    if (pendingGenerationComplete || pollCount > 20) {
                        clearInterval(pollInterval);
                        document.body.removeAttribute('data-crypto-initializing');
                        setButtonsDisabled(false);
                    }
                }, 500);
            } else {
                // No pending generation, enable buttons immediately
                document.body.removeAttribute('data-crypto-initializing');
                setButtonsDisabled(false);
            }
        } else {
            showMessage('Failed to initialize encryption', true);
            document.body.removeAttribute('data-crypto-initializing');
            setButtonsDisabled(false);
        }
        
    } catch (error) {
        console.error('[ChatList] Initialization error:', error);
        showMessage('Error initializing chat', true);
        document.body.removeAttribute('data-crypto-initializing');
        setButtonsDisabled(false);
    }
}

/**
 * Show the pre-key generation status banner.
 */
function showPreKeyGenerationBanner() {
    // Find or create banner container
    let bannerContainer = document.getElementById('banner-container');
    if (!bannerContainer) {
        // Create container if it doesn't exist
        const chatListContainer = document.getElementById('chat-list-container');
        if (chatListContainer && chatListContainer.parentNode) {
            bannerContainer = document.createElement('div');
            bannerContainer.id = 'banner-container';
            chatListContainer.parentNode.insertBefore(bannerContainer, chatListContainer);
        } else {
            return;
        }
    }
    
    // Create banner if it doesn't exist
    let banner = document.getElementById('prekey-generation-banner');
    if (!banner) {
        banner = document.createElement('div');
        banner.id = 'prekey-generation-banner';
        banner.className = 'mb-4 transition-all duration-300';
        bannerContainer.appendChild(banner);
    }
    
    updatePreKeyBanner();
}

/**
 * Update the pre-key generation banner content.
 */
function updatePreKeyBanner() {
    const banner = document.getElementById('prekey-generation-banner');
    if (!banner) return;
    
    if (preKeyGenerationStatus.error) {
        banner.className = 'bg-yellow-600 text-white px-4 py-3 mb-4 rounded-lg flex items-center justify-between transition-all duration-300';
        banner.innerHTML = `
            <div class="flex items-center">
                <svg class="w-5 h-5 mr-3 flex-shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z"></path>
                </svg>
                <div>
                    <span class="font-medium">Encryption Setup Warning</span>
                    <p class="text-sm opacity-90">${escapeHtml(preKeyGenerationStatus.error)}</p>
                </div>
            </div>
            <button id="dismiss-prekey-banner" class="text-white hover:text-gray-200 flex-shrink-0 ml-4">
                <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12"></path>
                </svg>
            </button>
        `;
        
        // Add dismiss handler
        const dismissBtn = document.getElementById('dismiss-prekey-banner');
        if (dismissBtn) {
            dismissBtn.addEventListener('click', hidePreKeyBanner);
        }
        
    } else if (preKeyGenerationStatus.completed) {
        banner.className = 'bg-green-600 text-white px-4 py-3 mb-4 rounded-lg flex items-center justify-between transition-all duration-300';
        banner.innerHTML = `
            <div class="flex items-center">
                <svg class="w-5 h-5 mr-3 flex-shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                    <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z"></path>
                </svg>
                <span class="font-medium">End-to-end encryption setup complete!</span>
            </div>
        `;
        
    } else if (preKeyGenerationStatus.inProgress) {
        banner.className = 'bg-blue-600 text-white px-4 py-3 mb-4 rounded-lg flex items-center transition-all duration-300';
        banner.innerHTML = `
            <div class="flex items-center">
                <svg class="animate-spin w-5 h-5 mr-3 flex-shrink-0" fill="none" viewBox="0 0 24 24">
                    <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4"></circle>
                    <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z"></path>
                </svg>
                <div>
                    <span class="font-medium">Setting up end-to-end encryption...</span>
                    <p class="text-sm opacity-90">This happens once and may take a moment. You can start chatting now!</p>
                </div>
            </div>
        `;
    }
}

/**
 * Hide and remove the pre-key generation banner with animation.
 */
function hidePreKeyBanner() {
    const banner = document.getElementById('prekey-generation-banner');
    if (banner) {
        banner.style.opacity = '0';
        banner.style.transform = 'translateY(-10px)';
        banner.style.maxHeight = '0';
        banner.style.marginBottom = '0';
        banner.style.padding = '0';
        banner.style.overflow = 'hidden';
        
        setTimeout(() => {
            banner.remove();
        }, 300);
    }
}

/**
 * Simple HTML escape for banner messages.
 */
function escapeHtml(str) {
    const div = document.createElement('div');
    div.textContent = str;
    return div.innerHTML;
}

/**
 * Get the current pre-key generation status.
 * Can be used by other modules to check status.
 */
export function getPreKeyGenerationStatus() {
    return { ...preKeyGenerationStatus };
}

/**
 * Check if a pre-key operation is currently in progress.
 */
export function isPreKeyOperationInProgress() {
    return preKeyOperationInProgress;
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
                <div class="mb-4">
                    <svg class="w-16 h-16 mx-auto text-gray-500" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5" d="M8 12h.01M12 12h.01M16 12h.01M21 12c0 4.418-4.03 8-9 8a9.863 9.863 0 01-4.255-.949L3 20l1.395-3.72C3.512 15.042 3 13.574 3 12c0-4.418 4.03-8 9-8s9 3.582 9 8z"></path>
                    </svg>
                </div>
                <p class="text-gray-400 mb-4">No chats yet. Start a conversation!</p>
                <a href="/new_chat" class="inline-flex items-center bg-blue-500 hover:bg-blue-600 text-white px-4 py-2 rounded-lg">
                    <svg class="w-5 h-5 mr-2" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 4v16m8-8H4"></path>
                    </svg>
                    New Chat
                </a>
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
            <a href="/chat/${chat.id}" class="block bg-gray-800 hover:bg-gray-700 rounded-lg p-4 transition-colors border border-gray-700">
                <div class="flex justify-between items-start">
                    <div class="flex-1 min-w-0">
                        <h3 class="font-semibold text-white truncate">
                            ${escapeHtml(chatName)}
                            ${chat.type === 'group' ? '<span class="ml-2 text-xs bg-blue-900 text-blue-300 px-2 py-1 rounded">Group</span>' : ''}
                        </h3>
                        <p class="text-gray-400 text-sm mt-1 truncate">${escapeHtml(truncatedMessage)}</p>
                    </div>
                    <span class="text-gray-500 text-xs ml-2 flex-shrink-0">${timeAgo}</span>
                </div>
            </a>
        `;
    }).join('');

    container.innerHTML = `
        <div class="space-y-3">
            ${chatHTML}
        </div>
    `;
}