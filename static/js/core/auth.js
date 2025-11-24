/**
 * Authentication functionality for login and registration.
 * @module core/auth
 */

import { appState } from './state.js';
import { showMessage, syncTimezoneWithBackend } from './utils.js';
import { cryptoManager } from '../crypto/crypto-manager.js';
import * as cryptoUtils from '../crypto/utils.js';
import { preKeyWorkerManager } from '../crypto/prekey-worker-manager.js';

// Track if pre-key operations are in progress to prevent duplicates
let preKeyUpdateInProgress = false;

/**
 * Initialize login form handler.
 * Invokes: POST /login, cryptoManager.initialize()
 * Side effects: Sets session, redirects to /chat on success
 */
export function initLoginForm() {
    const loginForm = document.getElementById('login-form');
    if (!loginForm) return;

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
            appState.setCurrentUser(username);
            await syncTimezoneWithBackend();
            
            const cryptoInit = await cryptoManager.initialize(username);
            if (cryptoInit) {
                // Check and update pre-keys after successful initialization (non-blocking)
                checkAndUpdatePreKeys(username).catch(err => {
                    console.error('[Auth] Background pre-key update failed:', err);
                });
                window.location.href = '/chat';
            } else {
                showMessage("Failed to initialize E2E encryption", true);
            }
        } else {
            alert(data.message);
        }
    });
}

/**
 * Initialize registration form handler.
 * Creates account immediately with identity key, then generates pre-keys in background.
 * Invokes: POST /register
 * Side effects: Creates user account, redirects to /chat immediately
 */
export function initRegisterForm() {
    const registerForm = document.getElementById('register-form');
    if (!registerForm) return;

    registerForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        const username = document.getElementById('username').value;
        const password = document.getElementById('password').value;
        const confirmPassword = document.getElementById('confirm-password').value;
        const e2ePassphrase = document.getElementById('e2e-passphrase').value;
        
        if (password !== confirmPassword) {
            showRegistrationError('Passwords do not match');
            return;
        }
        
        if (e2ePassphrase.length < 8) {
            showRegistrationError('E2E passphrase must be at least 8 characters long');
            return;
        }
        
        const submitBtn = registerForm.querySelector('button[type="submit"]');
        const originalBtnText = submitBtn.textContent;
        submitBtn.disabled = true;
        submitBtn.textContent = 'Creating account...';
        
        try {
            // Generate identity key pair (fast, ~350ms)
            const salt = cryptoUtils.generateSalt();
            const keyPair = cryptoUtils.deriveKeyPairFromPassphrase(e2ePassphrase, salt);
            
            // Create minimal public key bundle (identity key only, no pre-keys yet)
            const initialBundle = {
                identity_key: cryptoUtils.bytesToHex(keyPair.publicKey),
                signed_pre_key: null,
                one_time_pre_keys: []
            };
            
            // Store passphrase for later use
            cryptoUtils.storeE2EPassphrase(e2ePassphrase);
            
            // Register with server immediately (no pre-keys yet)
            const response = await fetch('/register', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ 
                    username, 
                    password, 
                    public_key_bundle: initialBundle,
                    passphrase_salt: cryptoUtils.arrayBufferToBase64(salt),
                })
            });
            
            const data = await response.json();
            
            if (data.status === 'OK') {
                // Store pending pre-key generation task
                storePendingPreKeyGeneration(username, e2ePassphrase, keyPair.privateKey);
                
                // Log the user in immediately
                const loginResponse = await fetch('/login', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ username, password })
                });
                
                const loginData = await loginResponse.json();
                
                if (loginData.status === 'OK') {
                    appState.setCurrentUser(username);
                    await syncTimezoneWithBackend();
                    
                    // Redirect immediately - pre-keys will generate in background on chat page
                    window.location.href = '/chat';
                } else {
                    // Registration succeeded but auto-login failed
                    showMessage('Registration successful! Please log in.', false);
                    window.location.href = '/login';
                }
            } else {
                showRegistrationError(data.message);
            }
        } catch (error) {
            console.error('Registration error:', error);
            showRegistrationError('Error during registration: ' + error.message);
        } finally {
            submitBtn.disabled = false;
            submitBtn.textContent = originalBtnText;
        }
    });
}

/**
 * Store pending pre-key generation task in sessionStorage.
 * This allows the chat page to pick up and complete the generation.
 */
function storePendingPreKeyGeneration(username, passphrase, identityPrivateKey) {
    const task = {
        username,
        passphrase,
        identityPrivateKey: Array.from(identityPrivateKey),
        createdAt: Date.now()
    };
    sessionStorage.setItem('pending_prekey_generation', JSON.stringify(task));
    console.log('[Auth] Stored pending pre-key generation task for:', username);
}

/**
 * Check for and execute pending pre-key generation.
 * Called from chat-list page on load.
 * @returns {Promise<boolean>} True if generation was performed successfully
 */
export async function processPendingPreKeyGeneration() {
    const taskJson = sessionStorage.getItem('pending_prekey_generation');
    if (!taskJson) {
        console.log('[Auth] No pending pre-key generation task found');
        return false;
    }
    
    // Prevent concurrent execution
    if (preKeyUpdateInProgress) {
        console.log('[Auth] Pre-key operation already in progress, skipping');
        return false;
    }
    
    preKeyUpdateInProgress = true;
    
    try {
        const task = JSON.parse(taskJson);
        
        // Validate task isn't too old (max 5 minutes)
        if (Date.now() - task.createdAt > 5 * 60 * 1000) {
            console.warn('[Auth] Pending pre-key task expired, removing');
            sessionStorage.removeItem('pending_prekey_generation');
            return false;
        }
        
        console.log('[Auth] Processing pending pre-key generation for:', task.username);
        
        // Initialize worker
        const workerReady = await preKeyWorkerManager.initialize();
        if (!workerReady) {
            throw new Error('Failed to initialize pre-key worker');
        }
        
        const identityPrivateKey = new Uint8Array(task.identityPrivateKey);
        
        // Generate pre-keys in background
        const preKeyBundle = await preKeyWorkerManager.generateAndStorePreKeys(
            task.passphrase,
            identityPrivateKey
        );
        
        // Upload to server
        await uploadPreKeys(task.username, preKeyBundle);
        
        // Clear the pending task ONLY after successful upload
        sessionStorage.removeItem('pending_prekey_generation');
        console.log('[Auth] Pending pre-key generation completed successfully for:', task.username);
        
        return true;
        
    } catch (error) {
        console.error('[Auth] Error processing pending pre-key generation:', error);
        // Don't remove task on error - will retry on next page load
        return false;
    } finally {
        preKeyUpdateInProgress = false;
    }
}

/**
 * Upload generated pre-keys to server.
 */
async function uploadPreKeys(username, preKeyBundle) {
    console.log('[Auth] Uploading pre-keys for:', username);
    
    // Upload signed pre-key
    const signedResponse = await fetch('/api/e2e/update_signed_prekey', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            username,
            signed_pre_key: preKeyBundle.signed_pre_key
        })
    });
    
    if (signedResponse.status !== 200) {
        const data = await signedResponse.json();
        throw new Error(`Failed to upload signed pre-key: ${data.message}`);
    }
    console.log('[Auth] Signed pre-key uploaded successfully');
    
    // Upload one-time pre-keys
    const otpResponse = await fetch('/api/e2e/add_onetime_prekeys', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            username,
            one_time_pre_keys: preKeyBundle.one_time_pre_keys
        })
    });
    
    if (otpResponse.status !== 200) {
        const data = await otpResponse.json();
        throw new Error(`Failed to upload one-time pre-keys: ${data.message}`);
    }
    console.log('[Auth] One-time pre-keys uploaded successfully');
}

/**
 * Show error message on registration form.
 */
function showRegistrationError(message) {
    const errorDiv = document.getElementById('error-message');
    if (errorDiv) {
        errorDiv.textContent = message;
        errorDiv.classList.remove('hidden');
    } else {
        alert(message);
    }
}

/**
 * Check and update pre-keys if needed.
 * Uses Web Worker for key generation.
 * Prevents duplicate operations using a flag.
 */
export async function checkAndUpdatePreKeys(username) {
    // Check if there's a pending generation task - if so, skip this check
    // The pending task will handle pre-key generation
    if (sessionStorage.getItem('pending_prekey_generation')) {
        console.log('[Auth] Pending pre-key generation exists, skipping checkAndUpdatePreKeys');
        return;
    }
    
    // Prevent concurrent execution
    if (preKeyUpdateInProgress) {
        console.log('[Auth] Pre-key operation already in progress, skipping');
        return;
    }
    
    preKeyUpdateInProgress = true;
    
    try {
        // Get current pre-key status from server
        const statusResponse = await fetch(`/api/e2e/prekey_status/${username}`);
        if (statusResponse.status !== 200) {
            console.warn('[Auth] Failed to get pre-key status');
            return;
        }
        
        const status = await statusResponse.json();
        if (status.status !== 'OK') {
            console.warn('[Auth] Pre-key status response not OK');
            return;
        }
        
        console.log('[Auth] Pre-key status:', status);
        
        const keyPair = cryptoManager.getKeyPair();
        const passphrase = cryptoUtils.getStoredE2EPassphrase();
        
        if (!passphrase || !keyPair) {
            console.warn('[Auth] Cannot update pre-keys: passphrase or keyPair not available');
            return;
        }
        
        // Determine what needs to be generated
        const needsSignedKey = status.signed_prekey_id === null || 
            (status.signed_prekey_timestamp && 
             Date.now() - status.signed_prekey_timestamp > cryptoUtils.PREKEY_CONFIG.SIGNED_KEY_ROTATION_MS);
        
        const needsOneTimeKeys = status.onetime_prekeys_count <= cryptoUtils.PREKEY_CONFIG.REPLENISH_THRESHOLD;
        
        if (!needsSignedKey && !needsOneTimeKeys) {
            console.log('[Auth] Pre-keys are up to date, no action needed');
            return;
        }
        
        // Initialize worker if needed
        const workerReady = await preKeyWorkerManager.initialize();
        if (!workerReady) {
            console.warn('[Auth] Failed to initialize worker for pre-key update');
            return;
        }
        
        // Generate and upload signed pre-key if needed
        if (needsSignedKey) {
            console.log('[Auth] Generating/rotating signed pre-key');
            
            const newKeyId = (status.signed_prekey_id || 0) + 1;
            const newSignedKey = await preKeyWorkerManager.generateSignedPreKey(
                passphrase,
                keyPair.privateKey,
                newKeyId
            );
            
            // Store locally
            cryptoUtils.storePreKeysLocally(newSignedKey, null);
            
            // Upload to server
            const response = await fetch('/api/e2e/update_signed_prekey', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    username,
                    signed_pre_key: {
                        key_id: newSignedKey.keyId,
                        public_key: cryptoUtils.bytesToHex(newSignedKey.publicKey),
                        signature: cryptoUtils.bytesToHex(newSignedKey.signature),
                        timestamp: newSignedKey.timestamp
                    }
                })
            });
            
            if (response.status === 200) {
                console.log('[Auth] Signed pre-key rotated successfully');
            } else {
                console.error('[Auth] Failed to upload signed pre-key');
            }
        }
        
        // Generate and upload one-time pre-keys if needed
        if (needsOneTimeKeys) {
            console.log(`[Auth] Replenishing one-time pre-keys (${status.onetime_prekeys_count} remaining)`);
            
            const startId = status.next_onetime_key_id || 1;
            const newKeys = await preKeyWorkerManager.generateOneTimePreKeys(
                passphrase,
                startId,
                cryptoUtils.PREKEY_CONFIG.REPLENISH_BATCH_SIZE
            );
            
            // Store locally
            cryptoUtils.storePreKeysLocally(null, newKeys);
            
            // Upload to server
            const keysForServer = new Array(newKeys.length);
            for (let i = 0; i < newKeys.length; i++) {
                keysForServer[i] = {
                    key_id: newKeys[i].keyId,
                    public_key: cryptoUtils.bytesToHex(newKeys[i].publicKey)
                };
            }
            
            const response = await fetch('/api/e2e/add_onetime_prekeys', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    username,
                    one_time_pre_keys: keysForServer
                })
            });
            
            if (response.status === 200) {
                console.log('[Auth] One-time pre-keys replenished successfully');
            } else {
                console.error('[Auth] Failed to upload one-time pre-keys');
            }
        }
        
    } catch (error) {
        console.error('[Auth] Error checking/updating pre-keys:', error);
    } finally {
        preKeyUpdateInProgress = false;
    }
}