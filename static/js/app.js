/**
 * Main entry point for the application.
 * Initializes crypto libraries and page-specific modules.
 * @module app
 */

import { x25519 } from '@noble/curves/ed25519';
import { io } from 'socket.io-client';

// Make crypto libraries and socket.io available globally
window.cryptoLibs = { x25519 };
window.io = io;

import { initLoginForm, initRegisterForm } from './core/auth.js';
import { initChatListPage } from './core/chat-list.js';
import { initChatPage } from './core/chat.js';
import { initNewChatForm } from './core/new-chat.js';
import { initEditNameModal, initManageUsersModal } from './core/modals.js';
import { initTestPage } from './core/test-page.js';

document.addEventListener('DOMContentLoaded', async () => {
    // Initialize page modules
    initLoginForm();
    initRegisterForm();
    initChatListPage();
    initChatPage();
    initNewChatForm();
    initEditNameModal();
    initManageUsersModal();
    initTestPage();
});