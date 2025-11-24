/**
 * Main entry point for the application.
 * Initializes crypto libraries and page-specific modules.
 * @module app
 */

import { x25519 } from 'https://esm.sh/@noble/curves@1.2.0/ed25519';

window.cryptoLibs = { x25519 };

import { initLoginForm, initRegisterForm } from './core/auth.js';
import { initChatListPage } from './core/chat-list.js';
import { initChatPage } from './core/chat.js';
import { initNewChatForm } from './core/new-chat.js';
import { initEditNameModal, initManageUsersModal } from './core/modals.js';
import { runAllTests, runPerformanceTests } from './test/test-runner.js';

document.addEventListener('DOMContentLoaded', () => {
    initLoginForm();
    initRegisterForm();
    initChatListPage();
    initChatPage();
    initNewChatForm();
    initEditNameModal();
    initManageUsersModal();
    
    const testButton = document.getElementById('run-tests-btn');
    if (testButton) {
        testButton.addEventListener('click', async (e) => {
            e.preventDefault();
            await runAllTests();
        });
    }
    
    // Add performance test button handler
    const perfButton = document.getElementById('run-perf-tests-btn');
    if (perfButton) {
        perfButton.addEventListener('click', async (e) => {
            e.preventDefault();
            await runPerformanceTests();
        });
    }

    const tbgdhButton = document.getElementById('run-tbgdh-tests-btn');
    if (tbgdhButton) {
        tbgdhButton.addEventListener('click', async (e) => {
            e.preventDefault();
            const { runTBGDHTests } = await import('./test/test-runner.js');
            await runTBGDHTests();
        });
    }
});