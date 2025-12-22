/**
 * Centralized modal management for the application.
 * All modal UI components are defined and managed here.
 * @module core/modals
 */

import { showMessage } from './utils.js';

/**
 * Create and display passphrase prompt modal.
 * @returns {Promise<string|null>} User passphrase or null if cancelled
 */
export function promptForPassphrase() {
    return new Promise((resolve) => {
        const modal = document.createElement('div');
        modal.id = 'passphrase-modal';
        modal.className = 'fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50';
        modal.innerHTML = `
            <div class="bg-gray-800 p-6 rounded-lg max-w-md w-full mx-4">
                <h3 class="text-lg font-bold text-white mb-4">E2E Encryption</h3>
                <p class="text-gray-300 mb-4">Please enter your E2E encryption passphrase:</p>
                <input type="password" id="passphrase-input" 
                       class="w-full px-3 py-2 border border-gray-600 rounded-md bg-gray-700 text-white focus:outline-none focus:ring-2 focus:ring-blue-500"
                       placeholder="Enter passphrase">
                <div class="mt-4 flex space-x-3">
                    <button id="passphrase-ok" class="bg-blue-500 hover:bg-blue-600 text-white px-4 py-2 rounded">OK</button>
                    <button id="passphrase-cancel" class="bg-gray-500 hover:bg-gray-600 text-white px-4 py-2 rounded">Cancel</button>
                </div>
            </div>
        `;

        document.body.appendChild(modal);

        const input = modal.querySelector('#passphrase-input');
        const okBtn = modal.querySelector('#passphrase-ok');
        const cancelBtn = modal.querySelector('#passphrase-cancel');

        input.focus();

        const cleanup = () => document.body.removeChild(modal);

        okBtn.onclick = () => {
            const passphrase = input.value.trim();
            cleanup();
            resolve(passphrase || null);
        };

        cancelBtn.onclick = () => {
            cleanup();
            resolve(null);
        };

        input.onkeypress = (e) => {
            if (e.key === 'Enter') okBtn.click();
            if (e.key === 'Escape') cancelBtn.click();
        };
    });
}

/**
 * Display test results modal.
 * @param {Array<Object>} results - Array of test result objects
 */
export function displayTestResults(results) {
    const modal = document.createElement('div');
    modal.className = 'fixed inset-0 bg-black bg-opacity-75 flex items-center justify-center z-50';
    
    let totalPassed = 0;
    let totalFailed = 0;
    let resultHTML = '';
    
    for (const result of results) {
        totalPassed += result.passed;
        totalFailed += result.failed;
        
        const statusClass = result.failed === 0 ? 'text-green-400' : 'text-yellow-400';
        
        resultHTML += `
            <div class="mb-4">
                <h3 class="font-bold ${statusClass}">${result.name}</h3>
                <p class="text-sm text-gray-300">Passed: ${result.passed}, Failed: ${result.failed}</p>
                ${result.errors.length > 0 ? `
                    <div class="mt-2 text-xs text-red-400">
                        ${result.errors.map(err => `<div>• ${err}</div>`).join('')}
                    </div>
                ` : ''}
            </div>
        `;
    }
    
    const overallStatus = totalFailed === 0 ? 'text-green-400' : 'text-yellow-400';
    
    modal.innerHTML = `
        <div class="bg-gray-800 p-6 rounded-lg max-w-2xl w-full mx-4 max-h-[80vh] overflow-y-auto">
            <h2 class="text-2xl font-bold text-white mb-4">Test Results</h2>
            
            <div class="mb-6 p-4 bg-gray-700 rounded">
                <h3 class="font-bold ${overallStatus} text-lg">Overall: ${totalPassed} passed, ${totalFailed} failed</h3>
            </div>
            
            ${resultHTML}
            
            <div class="mt-6">
                <button id="close-test-results" class="w-full bg-blue-500 hover:bg-blue-600 text-white font-medium py-2 px-4 rounded">
                    Close
                </button>
            </div>
        </div>
    `;
    
    document.body.appendChild(modal);
    
    document.getElementById('close-test-results').addEventListener('click', () => {
        document.body.removeChild(modal);
    });
    
    modal.addEventListener('click', (e) => {
        if (e.target === modal) {
            document.body.removeChild(modal);
        }
    });
}

/**
 * Initialize edit group name modal.
 * Invokes: POST /api/update_chat_name
 */
export function initEditNameModal() {
    const editNameBtn = document.getElementById('edit-name-btn');
    const editNameModal = document.getElementById('edit-name-modal');
    const groupNameInput = document.getElementById('group-name-input');
    const saveNameBtn = document.getElementById('save-name-btn');
    const cancelNameBtn = document.getElementById('cancel-name-btn');

    if (!editNameBtn || !editNameModal) return;

    editNameBtn.addEventListener('click', () => {
        const chatNameElement = document.getElementById('chat-name');
        const currentName = chatNameElement.textContent.trim();
        const isCustom = chatNameElement.dataset.custom === '1';
        
        groupNameInput.value = isCustom ? currentName : '';
        editNameModal.classList.remove('hidden');
        groupNameInput.focus();
    });

    cancelNameBtn.addEventListener('click', () => {
        editNameModal.classList.add('hidden');
    });

    saveNameBtn.addEventListener('click', async () => {
        const newName = groupNameInput.value.trim();
        const chatId = document.getElementById('chat-name').dataset.chatId;

        try {
            const response = await fetch('/api/update_chat_name', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    chat_id: parseInt(chatId),
                    name: newName
                })
            });

            const data = await response.json();
            if (data.status === 'OK') {
                const chatNameElement = document.getElementById('chat-name');
                if (newName) {
                    chatNameElement.textContent = newName;
                    chatNameElement.dataset.custom = '1';
                } else {
                    const participants = window.chatData.participants
                        .filter(p => p.username !== window.chatData.username)
                        .map(p => p.username)
                        .sort()
                        .join(', ');
                    const truncated = participants.length > 50 
                        ? participants.substring(0, 47) + '...' 
                        : participants;
                    chatNameElement.textContent = truncated;
                    chatNameElement.dataset.custom = '0';
                }
                editNameModal.classList.add('hidden');
                showMessage('Group name updated');
            } else {
                showMessage('Error updating name: ' + data.message, true);
            }
        } catch (error) {
            console.error('Error updating name:', error);
            showMessage('Error updating name', true);
        }
    });

    groupNameInput.addEventListener('keypress', (e) => {
        if (e.key === 'Enter') {
            saveNameBtn.click();
        }
    });

    editNameModal.addEventListener('click', (e) => {
        if (e.target === editNameModal) {
            editNameModal.classList.add('hidden');
        }
    });
}

/**
 * Initialize manage users modal.
 * Invokes: POST /api/add_user_to_chat, POST /api/remove_user_from_chat
 */
export function initManageUsersModal() {
    const manageUsersBtn = document.getElementById('manage-users-btn');
    const manageUsersModal = document.getElementById('manage-users-modal');
    const closeManageUsersBtn = document.getElementById('close-manage-users-btn');
    const addMemberBtn = document.getElementById('add-member-btn');
    const addMemberInput = document.getElementById('add-member-input');
    const currentMembersList = document.getElementById('current-members-list');

    if (!manageUsersBtn || !manageUsersModal) return;

    manageUsersBtn.addEventListener('click', () => {
        loadCurrentMembers();
        manageUsersModal.classList.remove('hidden');
    });

    closeManageUsersBtn.addEventListener('click', () => {
        manageUsersModal.classList.add('hidden');
    });

    function loadCurrentMembers() {
        const participants = window.chatData.participants;
        const currentUsername = window.chatData.username;
        
        currentMembersList.innerHTML = participants.map(p => {
            const isCurrentUser = p.username === currentUsername;
            const canRemove = !isCurrentUser && participants.length > 3;
            
            return `
                <div class="flex items-center justify-between bg-gray-700 px-3 py-2 rounded">
                    <span class="text-white">
                        ${p.username}${isCurrentUser ? ' (You)' : ''}
                    </span>
                    ${canRemove ? `
                        <button class="remove-member-btn text-red-400 hover:text-red-300 text-sm" data-username="${p.username}">
                            Remove
                        </button>
                    ` : ''}
                </div>
            `;
        }).join('');

        document.querySelectorAll('.remove-member-btn').forEach(btn => {
            btn.addEventListener('click', async (e) => {
                const username = e.target.dataset.username;
                if (confirm(`Remove ${username} from this group?`)) {
                    await removeMember(username);
                }
            });
        });
    }

    async function removeMember(username) {
        try {
            const response = await fetch('/api/remove_user_from_chat', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    chat_id: window.chatData.chatId,
                    username: username
                })
            });

            const data = await response.json();
            if (data.status === 'OK') {
                window.chatData.participants = window.chatData.participants.filter(
                    p => p.username !== username
                );
                
                loadCurrentMembers();
                
                const headerParticipants = document.getElementById('chat-header-participants');
                if (headerParticipants) {
                    headerParticipants.textContent = `${window.chatData.participants.length} members`;
                }
                
                // Update group encryption - remove member from tree
                try {
                    const groupCrypto = cryptoManager.getGroupCrypto();
                    groupCrypto.removeMember(window.chatData.chatId.toString(), username);
                    
                    // Upload updated tree state
                    const treeState = groupCrypto.getTreeState(window.chatData.chatId.toString());
                    await fetch('/api/group/tree_state', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                            chat_id: window.chatData.chatId,
                            tree_state: treeState
                        })
                    });
                } catch (cryptoError) {
                    console.error('[ManageUsers] Error updating group encryption:', cryptoError);
                }
                
                showMessage(`${username} removed from group`);
            } else {
                showMessage('Error removing member: ' + data.message, true);
            }
        } catch (error) {
            console.error('Error removing member:', error);
            showMessage('Error removing member', true);
        }
    }

    addMemberBtn.addEventListener('click', async () => {
        const username = addMemberInput.value.trim();
        if (!username) {
            showMessage('Please enter a username', true);
            return;
        }

        if (window.chatData.participants.some(p => p.username === username)) {
            showMessage('User is already in this group', true);
            return;
        }

        if (window.chatData.participants.length >= 16) {
            showMessage('Group is at maximum capacity (16 members)', true);
            return;
        }

        try {
            // First fetch the user's public key
            const pkResponse = await fetch(`/api/e2e/public_key/${username}`);
            const pkData = await pkResponse.json();
            
            if (pkData.status !== 'OK' || !pkData.public_key_bundle) {
                showMessage('User not found or has no encryption keys', true);
                return;
            }
            
            const response = await fetch('/api/add_user_to_chat', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    chat_id: window.chatData.chatId,
                    username: username
                })
            });

            const data = await response.json();
            if (data.status === 'OK') {
                window.chatData.participants.push({ username: username });
                
                loadCurrentMembers();
                
                const headerParticipants = document.getElementById('chat-header-participants');
                if (headerParticipants) {
                    headerParticipants.textContent = `${window.chatData.participants.length} members`;
                }
                
                // Update group encryption - add member to tree
                try {
                    const bundle = pkData.public_key_bundle;
                    const publicKey = cryptoUtils.hexToBytes(bundle.identity_key);
                    
                    const groupCrypto = cryptoManager.getGroupCrypto();
                    
                    // Add member with pre-key bundle for proxy creation
                    await groupCrypto.addMember(
                        window.chatData.chatId.toString(),
                        { id: username, publicKey: publicKey },
                        bundle  // Pre-key bundle for offline member
                    );
                    
                    // Upload updated tree state
                    const treeState = groupCrypto.getTreeState(window.chatData.chatId.toString());
                    await fetch('/api/group/tree_state', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                            chat_id: window.chatData.chatId,
                            tree_state: treeState
                        })
                    });
                } catch (cryptoError) {
                    console.error('[ManageUsers] Error updating group encryption:', cryptoError);
                    // Don't fail the whole operation - server side add succeeded
                }
                
                addMemberInput.value = '';
                
                showMessage(`${username} added to group`);
            } else {
                showMessage('Error adding member: ' + data.message, true);
            }
        } catch (error) {
            console.error('Error adding member:', error);
            showMessage('Error adding member', true);
        }
    });

    addMemberInput.addEventListener('keypress', (e) => {
        if (e.key === 'Enter') {
            addMemberBtn.click();
        }
    });

    manageUsersModal.addEventListener('click', (e) => {
        if (e.target === manageUsersModal) {
            manageUsersModal.classList.add('hidden');
        }
    });
}