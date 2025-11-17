/**
 * Authentication functionality for login and registration.
 * @module core/auth
 */

import { appState } from './state.js';
import { showMessage, syncTimezoneWithBackend } from './utils.js';
import { cryptoManager } from '../crypto/crypto-manager.js';
import * as cryptoUtils from '../crypto/utils.js';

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
 * Invokes: POST /register
 * Side effects: Creates user account, redirects to /login on success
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
            alert('Passwords do not match');
            return;
        }
        
        if (e2ePassphrase.length < 8) {
            alert('E2E passphrase must be at least 8 characters long');
            return;
        }
        
        try {
            const salt = cryptoUtils.generateSalt();
            const keyPair = cryptoUtils.deriveKeyPairFromPassphrase(e2ePassphrase, salt);
            const publicKeyBundle = cryptoUtils.createPublicKeyBundle(keyPair);
            
            cryptoUtils.storeE2EPassphrase(e2ePassphrase);
            
            const response = await fetch('/register', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ 
                    username, 
                    password, 
                    public_key_bundle: publicKeyBundle,
                    passphrase_salt: cryptoUtils.arrayBufferToBase64(salt),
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