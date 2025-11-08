document.addEventListener('DOMContentLoaded', () => {
    // Current timezone
    const LOCAL_TZ = Intl.DateTimeFormat().resolvedOptions().timeZone;

    // Global state
    let currentUser = null;
    let currentChat = null;
    let socket = null;
    let cryptoState = {
        initialized: false,
        keyPair: null,
        conversations: new Map(), // chat_id -> { masterSeed, lastMessage, nonce }
    };

    async function syncTimezoneWithBackend() {
        if (localStorage.getItem('tz_synced') === LOCAL_TZ) return;

        try {
            await fetch('/update_timezone', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ timezone: LOCAL_TZ })
            });
            localStorage.setItem('tz_synced', LOCAL_TZ);
        } catch (err) {
            console.warn('Could not sync time-zone:', err);
        }
    }

    // Utility function to show messages
    function showMessage(message, isError = false) {
        const alertDiv = document.createElement('div');
        alertDiv.className = `fixed top-4 right-4 p-4 rounded-md z-50 ${isError ? 'bg-red-600' : 'bg-green-600'} text-white`;
        alertDiv.textContent = message;
        document.body.appendChild(alertDiv);
        setTimeout(() => {
            document.body.removeChild(alertDiv);
        }, 3000);
    }

    async function promptForPassphrase(message = "Please enter your E2E encryption passphrase:") {
        return new Promise((resolve) => {
            const modal = document.createElement('div');
            modal.className = 'fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50';
            modal.innerHTML = `
                <div class="bg-gray-800 p-6 rounded-lg max-w-md w-full mx-4">
                    <h3 class="text-lg font-bold text-white mb-4">E2E Encryption</h3>
                    <p class="text-gray-300 mb-4">${message}</p>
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

    async function initCrypto(username) {
        console.log('[DEBUG] initCrypto called for user:', username);
        
        if (!username) {
            console.error('initCrypto called with null/undefined username');
            return false;
        }

        if (cryptoState.initialized) {
            console.log('Crypto already initialized');
            return true;
        }
        
        try {
            // Get stored passphrase or prompt for it
            let passphrase = e2eCrypto.getStoredE2EPassphrase();
            
            if (!passphrase) {
                passphrase = await promptForPassphrase("Enter your E2E passphrase to unlock encryption:");
                if (!passphrase) {
                    showMessage("E2E encryption setup cancelled", true);
                    return false;
                }
            }

            // Get user's salt and public key
            const saltResponse = await fetch(`/api/e2e/passphrase_salt/${username}`);
            const publicKeyResponse = await fetch(`/api/e2e/public_key/${username}`);
            
            if (saltResponse.status !== 200 || publicKeyResponse.status !== 200) {
                showMessage("E2E encryption not set up. Please register again.", true);
                return false;
            }

            const saltData = await saltResponse.json();
            const publicKeyData = await publicKeyResponse.json();
            
            const salt = e2eCrypto.base64ToArrayBuffer(saltData.passphrase_salt);
            
            // Validate passphrase by comparing public keys
            const isValid = e2eCrypto.validatePassphraseWithPublicKey(
                passphrase, 
                salt, 
                publicKeyData.public_key_bundle
            );
            
            if (!isValid) {
                e2eCrypto.clearStoredE2EPassphrase();
                showMessage("Invalid passphrase. Please try again.", true);
                return await initCrypto(username); // Retry
            }

            // Derive keypair
            const keyPair = await e2eCrypto.deriveKeyPairFromPassphrase(passphrase, salt);
            cryptoState.keyPair = keyPair;
            e2eCrypto.storeE2EPassphrase(passphrase);

            console.log('[DEBUG] User keypair derived successfully');

            // Get all user's chats
            const chatsResponse = await fetch('/api/chats');
            if (chatsResponse.status !== 200) {
                throw new Error('Failed to fetch chats');
            }

            const chatsData = await chatsResponse.json();
            if (chatsData.status !== 'OK') {
                throw new Error('Failed to fetch chats');
            }

            console.log('[DEBUG] Found', chatsData.chats.length, 'chats for user');

            // Initialize crypto for each chat
            for (const chat of chatsData.chats) {
                try {
                    console.log('[DEBUG] Initializing chat', chat.id, 'with', chat.participants.length, 'participants');
                    
                    // Check if this is a group chat (more than 2 participants)
                    const isGroupChat = chat.participants.length > 2;
                    console.log('[DEBUG] Chat', chat.id, 'is group chat:', isGroupChat);
                    
                    // Get chat nonce
                    const nonceResponse = await fetch(`/api/e2e/chat_nonce/${chat.id}`);
                    if (nonceResponse.status !== 200) {
                        console.error('[DEBUG] Failed to get nonce for chat', chat.id);
                        continue;
                    }
                    
                    const nonceData = await nonceResponse.json();
                    if (nonceData.status !== 'OK') {
                        console.error('[DEBUG] Invalid nonce response for chat', chat.id);
                        continue;
                    }
                    
                    const nonce = e2eCrypto.base64ToArrayBuffer(nonceData.salt_nonce);
                    let masterSeed;
                    
                    if (isGroupChat) {
                        console.log('[DEBUG] Processing group chat', chat.id);
                        
                        // For group chats, fetch the encrypted group secret
                        const groupSecretResponse = await fetch(`/api/e2e/group_secret/${chat.id}`);
                        
                        if (groupSecretResponse.status === 200) {
                            const groupSecretData = await groupSecretResponse.json();
                            
                            if (groupSecretData.status === 'OK' && groupSecretData.encrypted_group_secret) {
                                console.log('[DEBUG] Found encrypted group secret for chat', chat.id);
                                
                                // Decrypt the group secret
                                const groupSecret = await e2eCrypto.decryptGroupSecret(
                                    groupSecretData.encrypted_group_secret,
                                    keyPair
                                );
                                
                                // Derive master seed from group secret
                                masterSeed = await e2eCrypto.deriveGroupMasterSeed(
                                    groupSecret,
                                    chat.id.toString(),
                                    nonce
                                );
                                
                                console.log('[DEBUG] Group master seed derived for chat', chat.id);
                            } else {
                                console.warn('[DEBUG] No encrypted group secret found for group chat', chat.id);
                                continue;
                            }
                        } else {
                            console.warn('[DEBUG] Failed to fetch group secret for chat', chat.id, '- status:', groupSecretResponse.status);
                            continue;
                        }
                    } else {
                        console.log('[DEBUG] Processing direct chat', chat.id);
                        
                        // For direct chats, compute ECDH shared secret
                        const otherParticipant = chat.participants.find(p => p.username !== username);
                        if (!otherParticipant) {
                            console.error('[DEBUG] Could not find other participant in direct chat', chat.id);
                            continue;
                        }
                        
                        console.log('[DEBUG] Other participant in direct chat:', otherParticipant.username);
                        
                        // Get other user's public key
                        const pkResponse = await fetch(`/api/e2e/public_key/${otherParticipant.username}`);
                        if (pkResponse.status !== 200) {
                            console.error('[DEBUG] Failed to get public key for', otherParticipant.username);
                            continue;
                        }
                        
                        const pkData = await pkResponse.json();
                        if (pkData.status !== 'OK') {
                            console.error('[DEBUG] Invalid public key response for', otherParticipant.username);
                            continue;
                        }
                        
                        // Import other user's public key
                        const otherPublicKey = await e2eCrypto.importPublicKeyFromBundle(pkData.public_key_bundle);
                        
                        // Compute shared secret
                        const sharedSecret = await e2eCrypto.computeSharedSecret(keyPair, otherPublicKey);
                        
                        // Derive master seed
                        masterSeed = await e2eCrypto.deriveMasterSeed(sharedSecret, chat.id.toString(), nonce);
                        
                        console.log('[DEBUG] Direct chat master seed derived for chat', chat.id);
                    }
                    
                    // Find the highest message counter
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
                    
                    // Initialize conversation in E2E crypto manager
                    e2eCrypto.initializeConversation(chat.id.toString(), masterSeed);
                    
                    // Decrypt last message if it exists
                    let lastMessageDecrypted = null;
                    if (chat.last_message && chat.last_message.message) {
                        try {
                            const encryptedMessage = JSON.parse(chat.last_message.message);
                            lastMessageDecrypted = e2eCrypto.decryptInboundMessage(chat.id.toString(), encryptedMessage);
                            console.log('[DEBUG] Successfully decrypted last message for chat', chat.id);
                        } catch (error) {
                            console.error('[DEBUG] Error decrypting last message for chat', chat.id, error);
                            lastMessageDecrypted = '[Failed to decrypt]';
                        }
                    }
                    
                    // Store conversation data
                    cryptoState.conversations.set(chat.id, {
                        masterSeed: masterSeed,
                        lastMessage: lastMessageDecrypted,
                        nonce: nonce,
                        isGroupChat: isGroupChat,
                        otherParticipant: isGroupChat ? null : otherParticipant.username,
                        nextCounter: highestCounter + 1
                    });
                    
                    console.log(`[DEBUG] Initialized crypto for chat ${chat.id} (${isGroupChat ? 'group' : 'direct'})`);
                } catch (error) {
                    console.error(`[DEBUG] Failed to initialize crypto for chat ${chat.id}:`, error);
                }
            }

            cryptoState.initialized = true;
            console.log('[DEBUG] E2E encryption initialized successfully');
            return true;

        } catch (error) {
            console.error('[DEBUG] E2E setup error:', error);
            showMessage("Error setting up E2E encryption: " + error.message, true);
            return false;
        }
    }

    async function initializeConversationCrypto(chatId) {
        console.log('[DEBUG] initializeConversationCrypto called for chat:', chatId);
        
        // Check if already initialized
        if (cryptoState.conversations.has(chatId)) {
            console.log('[DEBUG] Conversation', chatId, 'already initialized');
            return true;
        }

        if (!cryptoState.initialized || !cryptoState.keyPair) {
            console.error('[DEBUG] Crypto not initialized');
            return false;
        }

        try {
            // Get chat participants to determine chat type
            const chatResponse = await fetch(`/api/chat/${chatId}`);
            if (chatResponse.status !== 200) return false;
            
            const chatData = await chatResponse.json();
            if (chatData.status !== 'OK') return false;

            const chat = chatData.chat;
            const isGroupChat = chat.participants.length > 2;
            
            console.log('[DEBUG] Chat', chatId, 'has', chat.participants.length, 'participants, isGroupChat:', isGroupChat);
            
            // Get chat nonce
            const nonceResponse = await fetch(`/api/e2e/chat_nonce/${chatId}`);
            if (nonceResponse.status !== 200) return false;
            
            const nonceData = await nonceResponse.json();
            if (nonceData.status !== 'OK') return false;
            
            const nonce = e2eCrypto.base64ToArrayBuffer(nonceData.salt_nonce);
            let masterSeed;
            
            if (isGroupChat) {
                console.log('[DEBUG] Initializing group chat crypto for chat', chatId);
                
                // For group chats, fetch the encrypted group secret
                const groupSecretResponse = await fetch(`/api/e2e/group_secret/${chatId}`);
                
                if (groupSecretResponse.status !== 200) {
                    console.error('[DEBUG] Failed to fetch group secret for chat', chatId);
                    return false;
                }
                
                const groupSecretData = await groupSecretResponse.json();
                
                if (groupSecretData.status !== 'OK' || !groupSecretData.encrypted_group_secret) {
                    console.error('[DEBUG] Invalid group secret response for chat', chatId);
                    return false;
                }
                
                console.log('[DEBUG] Decrypting group secret for chat', chatId);
                
                // Decrypt the group secret
                const groupSecret = await e2eCrypto.decryptGroupSecret(
                    groupSecretData.encrypted_group_secret,
                    cryptoState.keyPair
                );
                
                // Derive master seed from group secret
                masterSeed = await e2eCrypto.deriveGroupMasterSeed(
                    groupSecret,
                    chatId.toString(),
                    nonce
                );
                
                console.log('[DEBUG] Group master seed derived for chat', chatId);
            } else {
                console.log('[DEBUG] Initializing direct chat crypto for chat', chatId);
                
                // For direct chats, find the other participant
                const otherParticipant = chat.participants.find(p => p.username !== currentUser);
                if (!otherParticipant) return false;
                
                // Get other user's public key
                const pkResponse = await fetch(`/api/e2e/public_key/${otherParticipant.username}`);
                if (pkResponse.status !== 200) return false;
                
                const pkData = await pkResponse.json();
                if (pkData.status !== 'OK') return false;
                
                // Import other user's public key
                const otherPublicKey = await e2eCrypto.importPublicKeyFromBundle(pkData.public_key_bundle);
                
                // Compute shared secret
                const sharedSecret = await e2eCrypto.computeSharedSecret(cryptoState.keyPair, otherPublicKey);
                
                // Derive master seed
                masterSeed = await e2eCrypto.deriveMasterSeed(sharedSecret, chatId.toString(), nonce);
                
                console.log('[DEBUG] Direct chat master seed derived for chat', chatId);
            }

            let highestCounter = 0;
            if (chatData.chat.messages && chatData.chat.messages.length > 0) {
                for (const msg of chatData.chat.messages) {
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

            // Initialize conversation in E2E crypto manager
            e2eCrypto.initializeConversation(chatId.toString(), masterSeed);

            // Store conversation data
            cryptoState.conversations.set(chatId, {
                masterSeed: masterSeed,
                nonce: nonce,
                isGroupChat: isGroupChat,
                otherParticipant: isGroupChat ? null : otherParticipant.username,
                nextCounter: highestCounter + 1
            });

            console.log(`[DEBUG] Conversation ${chatId} crypto initialized with next counter: ${highestCounter + 1}`);
            return true;
        } catch (error) {
            console.error('[DEBUG] Conversation crypto initialization error:', error);
            return false;
        }
    }

    // Create chat functionality with group support
    async function createGroupChat(participantUsernames) {
        console.log('[DEBUG] Creating group chat with participants:', participantUsernames);
        
        try {
            // First create the chat on the server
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
            
            // Check if this is a group chat
            const allParticipants = [...participantUsernames];
            if (!allParticipants.includes(currentUser)) {
                allParticipants.push(currentUser);
            }
            
            const isGroupChat = allParticipants.length > 2;
            
            if (isGroupChat) {
                console.log('[DEBUG] Setting up encryption for group chat', chatId);
                
                // Generate a random group secret
                const groupSecret = e2eCrypto.generateGroupSecret();
                console.log('[DEBUG] Generated group secret');
                
                // Get public keys for all participants
                const encryptedSecrets = {};
                
                for (const username of allParticipants) {
                    console.log('[DEBUG] Encrypting group secret for', username);
                    
                    // Get user's public key
                    const pkResponse = await fetch(`/api/e2e/public_key/${username}`);
                    if (pkResponse.status !== 200) {
                        console.error('[DEBUG] Failed to get public key for', username);
                        continue;
                    }
                    
                    const pkData = await pkResponse.json();
                    if (pkData.status !== 'OK') {
                        console.error('[DEBUG] Invalid public key response for', username);
                        continue;
                    }
                    
                    // Get user ID
                    const userResponse = await fetch('/api/users');
                    const userData = await userResponse.json();
                    
                    // This is a workaround - we'd need a better API to get user IDs
                    // For now, we'll use the index + 1 as a simple ID mapping
                    // In production, the server should provide user IDs properly
                    const userIndex = userData.users.indexOf(username);
                    const userId = userIndex + 1; // Simple mapping for demo
                    
                    // Encrypt group secret for this user
                    const encryptedSecret = await e2eCrypto.encryptGroupSecretForMember(
                        groupSecret,
                        pkData.public_key_bundle
                    );
                    
                    encryptedSecrets[userId] = encryptedSecret;
                    console.log('[DEBUG] Encrypted group secret for user', username, 'with ID', userId);
                }
                
                console.log('[DEBUG] Sending encrypted group secrets to server');
                
                // Send encrypted secrets to server
                const secretsResponse = await fetch(`/api/e2e/group_secret/${chatId}`, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        encrypted_secrets: encryptedSecrets
                    })
                });
                
                if (secretsResponse.status !== 200) {
                    console.error('[DEBUG] Failed to set group secrets on server');
                }
                
                const secretsData = await secretsResponse.json();
                console.log('[DEBUG] Server response for group secrets:', secretsData);
            }
            
            return chatId;
        } catch (error) {
            console.error('[DEBUG] Error creating group chat:', error);
            throw error;
        }
    }

    // Login functionality
    const loginForm = document.getElementById('login-form');
    if (loginForm) {
        loginForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const username = document.getElementById('username').value;
            const password = document.getElementById('password').value;
            const response = await fetch('/login', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ username, password })
            });
            const data = await response.json();
            if (data.status === 'OK') {
                currentUser = username;
                await syncTimezoneWithBackend();
                
                // Initialize E2E encryption
                const cryptoInit = await initCrypto(username);
                if (cryptoInit) {
                    window.location.href = '/chat';
                } else {
                    showMessage("Failed to initialize E2E encryption", true);
                }
            } else {
                alert(data.message);
            }
        });
    }

    // Register functionality
    const registerForm = document.getElementById('register-form');
    if (registerForm) {
        registerForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const username = document.getElementById('username').value;
            const password = document.getElementById('password').value;
            const confirmPassword = document.getElementById('confirm-password').value;
            const e2ePassphrase = document.getElementById('e2e-passphrase').value;
            
            if (password !== confirmPassword) {
                alert('Passwords do not match');
                return;
            }
            
            if (e2ePassphrase.length < 8) {
                alert('E2E passphrase must be at least 8 characters long');
                return;
            }
            
            try {
                // Generate E2E encryption keys
                const salt = e2eCrypto.generateSalt();
                const keyPair = await e2eCrypto.deriveKeyPairFromPassphrase(e2ePassphrase, salt);
                const publicKeyBundle = await e2eCrypto.createPublicKeyBundle(keyPair);
                
                // Store the passphrase for this session
                e2eCrypto.storeE2EPassphrase(e2ePassphrase);
                
                const response = await fetch('/register', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ 
                        username, 
                        password, 
                        public_key_bundle: publicKeyBundle,
                        passphrase_salt: e2eCrypto.arrayBufferToBase64(salt),
                    })
                });
                const data = await response.json();
                if (data.status === 'OK') {
                    alert('Registration successful! Please save your E2E passphrase safely and login.');
                    window.location.href = '/login';
                } else {
                    alert(data.message);
                }
            } catch (error) {
                console.error('E2E setup error:', error);
                alert('Error setting up end-to-end encryption: ' + error.message);
            }
        });
    }

    // Chat selection page
    const chatListContainer = document.getElementById('chat-list-container');
    if (chatListContainer) {
        // Get username from page data
        const usernameElement = document.querySelector('[data-username]');
        if (usernameElement) {
            currentUser = usernameElement.dataset.username;
            initCrypto(currentUser).then(success => {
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

        if (chats.length === 0) {
            container.innerHTML = `
                <div class="text-center py-8">
                    <p class="text-gray-400">No chats yet. Create a new chat to get started!</p>
                </div>
            `;
            return;
        }

        const chatHTML = chats.map((chat, index) => {
            let chatName;
            
            if (chat.type === 'group') {
                // For group chats, use custom name if available, otherwise generate from members
                if (chat.name) {
                    chatName = chat.name;
                } else {
                    // Get other participants (exclude current user)
                    const otherParticipants = chat.participants
                        .filter(p => p.username !== currentUser)
                        .map(p => p.username)
                        .sort();
                    
                    // Create member list with truncation
                    if (otherParticipants.length === 0) {
                        chatName = 'Empty Group';
                    } else {
                        const memberList = otherParticipants.join(', ');
                        // Truncate at 40 characters for chat list
                        chatName = memberList.length > 40 
                            ? memberList.substring(0, 37) + '...' 
                            : memberList;
                    }
                }
            } else {
                // For direct chats, show the other user's name
                chatName = chat.participants.find(p => p.username !== currentUser)?.username || 'Unknown';
            }
            
            // Get decrypted last message from crypto state
            let lastMessageText = 'No messages yet';
            const conversationData = cryptoState.conversations.get(chat.id);
            if (conversationData && conversationData.lastMessage) {
                lastMessageText = conversationData.lastMessage;
            }

            // Truncate last message after 50 characters
            const truncatedMessage = lastMessageText.length > 50 ? 
                                    lastMessageText.substring(0, 47) + '...' : 
                                    lastMessageText;

            // Format time since last message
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

        // Create container with dividers
        container.innerHTML = `
            <div class="divide-y divide-gray-200">
                ${chatHTML}
            </div>
        `;
    }

    // Individual chat page
    const chatContainer = document.getElementById('chat-container');
    if (chatContainer) {
        const chatId = window.location.pathname.split('/').pop();
        if (chatId && !isNaN(chatId)) {
            currentChat = parseInt(chatId);
            initializeChatPage(currentChat);
        }
    }

    async function initializeChatPage(chatId) {
        const username = window.chatData.username;
        
        if (!username) {
            showMessage("User session not found. Please login again.", true);
            window.location.href = '/login';
            return;
        }
        
        currentUser = username;
        console.log('[DEBUG] Initializing chat page for user:', username, 'chat:', chatId);
        
        // Initialize crypto if not already done
        if (!cryptoState.initialized) {
            const cryptoInit = await initCrypto(username);
            if (!cryptoInit) {
                showMessage("E2E encryption setup required", true);
                return;
            }
        }

        // Initialize conversation crypto if needed
        if (!cryptoState.conversations.has(chatId)) {
            const cryptoSetup = await initializeConversationCrypto(chatId);
            if (!cryptoSetup) {
                showMessage("Failed to initialize chat encryption", true);
                return;
            }
        }

        // Load chat data
        await loadChatData(chatId);
        
        // Setup WebSocket
        setupWebSocket(chatId);
        
        // Setup message form
        setupMessageForm(chatId);
    }

    async function loadChatData(chatId) {
        try {
            console.log('[DEBUG] Loading chat data for chat:', chatId);
            
            // Hide loading spinner and show messages
            const loadingElement = document.getElementById('loading');
            if (loadingElement) {
                loadingElement.style.display = 'none';
            }
            
            // Use data from window.chatData if available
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
            
            console.log('[DEBUG] Chat has', chat.messages ? chat.messages.length : 0, 'messages');
            
            // After loading messages, ensure our counter is synced
            if (chat.messages && chat.messages.length > 0) {
                let highestCounter = 0;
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
                
                // Update the counter to the next value
                e2eCrypto.setCounter(chatId.toString(), highestCounter + 1);
                
                // Update our local state
                const convState = cryptoState.conversations.get(chatId);
                if (convState) {
                    convState.nextCounter = highestCounter + 1;
                }
                
                console.log(`[DEBUG] Synced counter for chat ${chatId} to ${highestCounter + 1}`);
            }

            // Display messages
            await displayMessages(chat.messages, chatId);
        } catch (error) {
            console.error('[DEBUG] Error loading chat:', error);
            showMessage('Error loading chat data', true);
        }
    }

    function displayMessages(messages, chatId) {
        const container = document.getElementById('chat-container');
        if (!container) return;

        // Clear loading content
        container.innerHTML = '';

        if (!messages || messages.length === 0) {
            container.innerHTML = '<div id="empty-chat-message" class="flex justify-center items-center h-full text-gray-500">No messages yet. Start the conversation!</div>';
            return;
        }

        // Get chat type and participants
        const isGroupChat = window.chatData.participants.length > 2;
        console.log('[DEBUG] Displaying', messages.length, 'messages for', isGroupChat ? 'group' : 'direct', 'chat');
        
        // Track decryption statistics
        let successfulDecryptions = 0;
        let failedDecryptions = 0;
        
        // Group messages by date
        const messagesByDate = groupMessagesByDate(messages, chatId);
        
        for (const [dateHeader, dateMessages] of Object.entries(messagesByDate)) {
            // Add date header
            const dateDiv = document.createElement('div');
            dateDiv.className = 'flex items-center justify-center my-4';
            dateDiv.innerHTML = `<div class="bg-gray-300 text-gray-700 px-3 py-1 rounded-full text-xs font-medium date-header">${dateHeader}</div>`;
            container.appendChild(dateDiv);
            
            // Add messages for this date
            for (const message of dateMessages) {
                let messageText = '';
                
                if (message.message) {
                    try {
                        const encryptedMessage = JSON.parse(message.message);
                        messageText = e2eCrypto.decryptInboundMessage(chatId.toString(), encryptedMessage);
                        successfulDecryptions++;
                    } catch (error) {
                        console.error('[DEBUG] Decryption error for message from', message.sender, ':', error);
                        messageText = '[Failed to decrypt]';
                        failedDecryptions++;
                    }
                }
                else {
                    messageText = '[Invalid message format]';
                    failedDecryptions++;
                }

                const messageDiv = document.createElement('div');
                const isOwn = message.sender === currentUser;
                messageDiv.className = `mb-4 message-item ${isOwn ? 'text-right' : 'text-left'}`;
                messageDiv.dataset.timestamp = message.timestamp;
                
                const time = new Date(message.timestamp * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
                
                messageDiv.innerHTML = `
                    <div class="inline-block max-w-xs lg:max-w-md px-4 py-2 rounded-lg ${isOwn ? 'bg-blue-500 text-white' : 'bg-gray-300 text-gray-800 shadow'}" style="word-wrap: break-word; word-break: break-word; max-width: 80%; text-align: left;">
                        <p style="margin: 0;">${messageText}</p>
                        <span class="text-xs opacity-75 block text-right mt-1">${time}</span>
                    </div>
                    ${!isOwn && isGroupChat ? `<div class="text-xs text-gray-400 mt-1">${message.sender}</div>` : ''}
                `;
                
                container.appendChild(messageDiv);
            }
        }

        console.log('[DEBUG] Decryption statistics: Success:', successfulDecryptions, 'Failed:', failedDecryptions);
        
        // Scroll to bottom
        container.scrollTop = container.scrollHeight;
    }

    // Helper function to group messages by date
    function groupMessagesByDate(messages, chatId) {
        const result = {};
        const today = new Date();
        const yesterday = new Date(today);
        yesterday.setDate(yesterday.getDate() - 1);
        
        // Format dates
        const todayStr = today.toDateString();
        const yesterdayStr = yesterday.toDateString();
        
        for (const message of messages) {
            const messageDate = new Date(message.timestamp * 1000);
            const messageDateStr = messageDate.toDateString();
            
            let dateHeader;
            
            if (messageDateStr === todayStr) {
                dateHeader = 'Today';
            } else if (messageDateStr === yesterdayStr) {
                dateHeader = 'Yesterday';
            } else if (today - messageDate < 7 * 24 * 60 * 60 * 1000) {
                // Less than a week ago - show weekday
                dateHeader = messageDate.toLocaleDateString(undefined, { weekday: 'long' });
            } else {
                // More than a week ago - show date
                dateHeader = messageDate.toLocaleDateString();
            }
            
            if (!result[dateHeader]) {
                result[dateHeader] = [];
            }
            
            result[dateHeader].push(message);
        }
        
        return result;
    }

    function setupWebSocket(chatId) {
        if (socket) socket.disconnect();
        
        socket = io();
        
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

    async function addMessageToDisplay(messageData) {
        const container = document.getElementById('chat-container');
        if (!container) return;

        // Remove empty chat message if present
        const emptyMessage = document.getElementById('empty-chat-message');
        if (emptyMessage) {
            emptyMessage.remove();
        }

        let messageText = '';
        
        if (messageData.encrypted_message) {
            try {
                messageText = await e2eCrypto.decryptInboundMessage(currentChat.toString(), messageData.encrypted_message);
                console.log('[DEBUG] Successfully decrypted incoming message');
            } catch (error) {
                console.error('[DEBUG] Decryption error for incoming message:', error);
                messageText = '[Failed to decrypt]';
            }
        } else {
            messageText = messageData.message || '[Invalid message]';
        }

        // Check if we need to add a new date header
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
        
        // Check if we need to add the date header
        // Get all existing messages to check the last one's date
        const allMessages = container.querySelectorAll('.message-item');
        let needsDateHeader = true;
        
        if (allMessages.length > 0) {
            const lastMessage = allMessages[allMessages.length - 1];
            const lastTimestamp = parseInt(lastMessage.dataset.timestamp);
            const lastMessageDate = new Date(lastTimestamp * 1000);
            
            // Only add header if this message is on a different day than the last
            if (lastMessageDate.toDateString() === messageDate.toDateString()) {
                needsDateHeader = false;
            }
        }
        
        if (needsDateHeader) {
            const dateDiv = document.createElement('div');
            dateDiv.className = 'flex items-center justify-center my-4';
            dateDiv.innerHTML = `<div class="bg-gray-300 text-gray-700 px-3 py-1 rounded-full text-xs font-medium date-header">${dateHeader}</div>`;
            container.appendChild(dateDiv);
        }

        // Get chat type
        const isGroupChat = window.chatData.participants.length > 2;

        const messageDiv = document.createElement('div');
        const isOwn = messageData.sender === currentUser;
        messageDiv.className = `mb-4 message-item ${isOwn ? 'text-right' : 'text-left'}`;
        messageDiv.dataset.timestamp = messageData.timestamp;
        
        const time = messageDate.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
        
        messageDiv.innerHTML = `
            <div class="inline-block max-w-xs lg:max-w-md px-4 py-2 rounded-lg ${isOwn ? 'bg-blue-500 text-white' : 'bg-gray-300 text-gray-800 shadow'}" style="word-wrap: break-word; word-break: break-word; max-width: 80%; text-align: left;">
                <p style="margin: 0;">${messageText}</p>
                <span class="text-xs opacity-75 block text-right mt-1">${time}</span>
            </div>
            ${!isOwn && isGroupChat ? `<div class="text-xs text-gray-400 mt-1">${messageData.sender}</div>` : ''}
        `;
        
        container.appendChild(messageDiv);
        container.scrollTop = container.scrollHeight;
    }

    function setupMessageForm(chatId) {
        const messageForm = document.getElementById('send-form');
        const messageInput = document.getElementById('message');
        const charCounter = document.getElementById('char-counter');
        
        if (!messageForm || !messageInput) {
            console.error('[DEBUG] Message form elements not found');
            return;
        }

        console.log('[DEBUG] Setting up message form for chat', chatId);

        // Auto-resize textarea
        function autoResize() {
            messageInput.style.height = 'auto';
            messageInput.style.height = messageInput.scrollHeight + 'px';
            
            // Update character counter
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
                // Get next message counter
                const counter = e2eCrypto.getCurrentCounter(chatId.toString());
                
                console.log('[DEBUG] Encrypting message with counter:', counter);
                
                // Encrypt message
                const encryptedMessage = await e2eCrypto.encryptOutboundMessage(chatId.toString(), messageText, counter);
                
                // Send to server
                const response = await fetch('/api/send_message', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        chat_id: chatId,
                        encrypted_message: encryptedMessage,
                        message_counter: counter
                    })
                });
                
                const data = await response.json();
                if (data.status === 'OK') {
                    // INCREMENT THE COUNTER AFTER SUCCESSFUL SEND
                    e2eCrypto.incrementCounter(chatId.toString());
                    
                    // Also update our local state
                    const convState = cryptoState.conversations.get(chatId);
                    if (convState) {
                        convState.nextCounter = counter + 1;
                    }
                    messageInput.value = '';
                    autoResize(); // Reset height
                    console.log('[DEBUG] Message sent successfully');
                } else {
                    showMessage('Error sending message: ' + data.message, true);
                }
            } catch (error) {
                console.error('[DEBUG] Error sending message:', error);
                showMessage('Error sending message: ' + error.message, true);
            }
        });

        // Send on Enter key (without shift)
        messageInput.addEventListener('keypress', (e) => {
            if (e.key === 'Enter' && !e.shiftKey) {
                e.preventDefault();
                messageForm.dispatchEvent(new Event('submit'));
            }
        });
    }

    // New chat functionality
    const newChatForm = document.getElementById('new-chat-form');
    if (newChatForm) {
        setupNewChatForm();
    }

    function setupNewChatForm() {
        const form = document.getElementById('new-chat-form');
        const recipientInput = document.getElementById('recipient-input');
        const recipientContainer = document.getElementById('recipient-container');
        
        if (!form || !recipientInput || !recipientContainer) return;
        
        // Show the container
        recipientContainer.classList.remove('hidden');
        
        // Array to store selected recipients
        const selectedRecipients = [];
        
        // Function to add recipient chip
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
            
            // Add remove functionality
            const removeBtn = chip.querySelector('button');
            removeBtn.addEventListener('click', () => {
                chip.remove();
                const index = selectedRecipients.indexOf(username);
                if (index > -1) selectedRecipients.splice(index, 1);
            });
            
            recipientContainer.appendChild(chip);
            selectedRecipients.push(username);
        }
        
        // Handle input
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
        
        // Handle form submission
        form.addEventListener('submit', async (e) => {
            e.preventDefault();
            
            // Add any text in input as final recipient
            const finalUsername = recipientInput.value.trim();
            if (finalUsername) {
                addRecipientChip(finalUsername);
                recipientInput.value = '';
            }
            
            if (selectedRecipients.length === 0) {
                showMessage('Please add at least one recipient', true);
                return;
            }
            
            console.log('[DEBUG] Creating chat with recipients:', selectedRecipients);
            
            try {
                // Use the new createGroupChat function for proper encryption setup
                const chatId = await createGroupChat(selectedRecipients);
                window.location.href = `/chat/${chatId}`;
            } catch (error) {
                console.error('[DEBUG] Error creating chat:', error);
                showMessage('Error creating chat', true);
            }
        });
    }

    // Edit Group Name Modal
    const editNameBtn = document.getElementById('edit-name-btn');
    const editNameModal = document.getElementById('edit-name-modal');
    const groupNameInput = document.getElementById('group-name-input');
    const saveNameBtn = document.getElementById('save-name-btn');
    const cancelNameBtn = document.getElementById('cancel-name-btn');

    if (editNameBtn && editNameModal) {
        editNameBtn.addEventListener('click', () => {
            const chatNameElement = document.getElementById('chat-name');
            const currentName = chatNameElement.textContent.trim();
            const isCustom = chatNameElement.dataset.custom === '1';
            
            // Only populate if it's a custom name (not generated from members)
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
                    // Update the chat name in the header
                    const chatNameElement = document.getElementById('chat-name');
                    if (newName) {
                        chatNameElement.textContent = newName;
                        chatNameElement.dataset.custom = '1';
                    } else {
                        // If empty, regenerate from members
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

        // Allow Enter key to save
        groupNameInput.addEventListener('keypress', (e) => {
            if (e.key === 'Enter') {
                saveNameBtn.click();
            }
        });
    }

    // Manage Users Modal
    const manageUsersBtn = document.getElementById('manage-users-btn');
    const manageUsersModal = document.getElementById('manage-users-modal');
    const closeManageUsersBtn = document.getElementById('close-manage-users-btn');
    const addMemberBtn = document.getElementById('add-member-btn');
    const addMemberInput = document.getElementById('add-member-input');
    const currentMembersList = document.getElementById('current-members-list');

    if (manageUsersBtn && manageUsersModal) {
        manageUsersBtn.addEventListener('click', () => {
            loadCurrentMembers();
            manageUsersModal.classList.remove('hidden');
        });

        closeManageUsersBtn.addEventListener('click', () => {
            manageUsersModal.classList.add('hidden');
        });

        async function loadCurrentMembers() {
            const participants = window.chatData.participants;
            const currentUsername = window.chatData.username;
            
            currentMembersList.innerHTML = participants.map(p => {
                const isCurrentUser = p.username === currentUsername;
                const canRemove = !isCurrentUser && participants.length > 3; // Can't go below 3 members for group
                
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

            // Add event listeners to remove buttons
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
                    // Remove from local participants array
                    window.chatData.participants = window.chatData.participants.filter(
                        p => p.username !== username
                    );
                    
                    // Reload the member list
                    loadCurrentMembers();
                    
                    // Update header participant count
                    const headerParticipants = document.getElementById('chat-header-participants');
                    if (headerParticipants) {
                        headerParticipants.textContent = `${window.chatData.participants.length} members`;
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

            // Check if user is already in the group
            if (window.chatData.participants.some(p => p.username === username)) {
                showMessage('User is already in this group', true);
                return;
            }

            // Check if we're at max capacity
            if (window.chatData.participants.length >= 16) {
                showMessage('Group is at maximum capacity (16 members)', true);
                return;
            }

            try {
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
                    // Add to local participants array
                    window.chatData.participants.push({ username: username });
                    
                    // Reload the member list
                    loadCurrentMembers();
                    
                    // Update header participant count
                    const headerParticipants = document.getElementById('chat-header-participants');
                    if (headerParticipants) {
                        headerParticipants.textContent = `${window.chatData.participants.length} members`;
                    }
                    
                    // Clear input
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

        // Allow Enter key to add member
        addMemberInput.addEventListener('keypress', (e) => {
            if (e.key === 'Enter') {
                addMemberBtn.click();
            }
        });
    }

    // Close modals when clicking outside
    if (editNameModal) {
        editNameModal.addEventListener('click', (e) => {
            if (e.target === editNameModal) {
                editNameModal.classList.add('hidden');
            }
        });
    }

    if (manageUsersModal) {
        manageUsersModal.addEventListener('click', (e) => {
            if (e.target === manageUsersModal) {
                manageUsersModal.classList.add('hidden');
            }
        });
    }
});