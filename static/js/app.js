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

document.addEventListener('DOMContentLoaded', () => {
    initLoginForm();
    initRegisterForm();
    initChatListPage();
    initChatPage();
    initNewChatForm();
    initEditNameModal();
    initManageUsersModal();
    
    // Test button handlers
    const testButton = document.getElementById('run-tests-btn');
    if (testButton) {
        testButton.addEventListener('click', async (e) => {
            e.preventDefault();
            const { runAllTests } = await import('./test/refactored-test-runner.js');
            await runAllTests();
        });
    }
    
    const perfButton = document.getElementById('run-perf-tests-btn');
    if (perfButton) {
        perfButton.addEventListener('click', async (e) => {
            e.preventDefault();
            const { runPerformanceTests } = await import('./test/refactored-test-runner.js');
            await runPerformanceTests();
        });
    }
});
