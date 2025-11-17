/**
 * New chat creation functionality.
 * @module core/new-chat
 */

import { showMessage } from './utils.js';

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
        });
        
        recipientContainer.appendChild(chip);
        selectedRecipients.push(username);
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
        
        if (selectedRecipients.length > 1) {
            showMessage('Group chats not yet supported. Please select only one recipient.', true);
            return;
        }
        
        console.log('[DEBUG] Creating chat with recipients:', selectedRecipients);
        
        try {
            const chatId = await createChat(selectedRecipients);
            window.location.href = `/chat/${chatId}`;
        } catch (error) {
            console.error('[DEBUG] Error creating chat:', error);
            showMessage('Error creating chat', true);
        }
    });
}

/**
 * Create direct chat.
 * @param {Array<string>} participantUsernames - Usernames to include
 * @returns {Promise<number>} Created chat ID
 */
async function createChat(participantUsernames) {
    console.log('[DEBUG] Creating chat with participants:', participantUsernames);
    
    try {
        const createResponse = await fetch('/api/create_chat', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                participants: participantUsernames
            })
        });
        
        const createData = await createResponse.json();
        if (createData.status !== 'OK') {
            throw new Error('Failed to create chat: ' + createData.message);
        }
        
        const chatId = createData.chat_id;
        console.log('[DEBUG] Chat created with ID:', chatId);
        
        return chatId;
    } catch (error) {
        console.error('[DEBUG] Error creating chat:', error);
        throw error;
    }
}