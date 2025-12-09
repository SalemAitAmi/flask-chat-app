/**
 * Main entry point for the application.
 * Initializes crypto libraries and page-specific modules.
 * @module app
 */

import { x25519 } from '@noble/curves/ed25519';
import { io } from 'socket.io-client';
import { io } from 'socket.io-client';

// Make crypto libraries and socket.io available globally
// Make crypto libraries and socket.io available globally
window.cryptoLibs = { x25519 };
window.io = io;
window.io = io;

import { initLoginForm, initRegisterForm } from './core/auth.js';
import { initChatListPage } from './core/chat-list.js';
import { initChatPage } from './core/chat.js';
import { initNewChatForm } from './core/new-chat.js';
import { initEditNameModal, initManageUsersModal } from './core/modals.js';

/**
 * Check test configuration and auto-run if server indicates
 */
async function checkTestConfiguration() {
    try {
        const response = await fetch('/api/test/config');
        if (!response.ok) return null;
        
        const config = await response.json();
        
        if (config.autoRun && config.mode) {
            console.log(`🧪 Auto-running ${config.mode} tests (server-initiated)...`);
            
            // Dynamically import test runner
            const { runAllTests, runPerformanceTests } = await import('./test/system/test-runner.js');
            
            if (config.mode === 'performance') {
                await runPerformanceTests();
            } else if (config.mode === 'system') {
                await runAllTests();
            }
        }
        
        return config;
    } catch (error) {
        // Test config endpoint might not exist or server isn't in test mode
        return null;
    }
}

document.addEventListener('DOMContentLoaded', async () => {
    // Clear localStorage for fresh state
    localStorage.clear();
    
    // Initialize page modules
    initLoginForm();
    initRegisterForm();
    initChatListPage();
    initChatPage();
    initNewChatForm();
    initEditNameModal();
    initManageUsersModal();
    
    // Check for auto-test mode from server
    await checkTestConfiguration();
    
    // Manual test button handlers
    const testButton = document.getElementById('run-tests-btn');
    if (testButton) {
        testButton.addEventListener('click', async (e) => {
            e.preventDefault();
            testButton.disabled = true;
            testButton.textContent = 'Running...';
            
            try {
                const { runAllTests } = await import('./test/system/test-runner.js');
                await runAllTests();
            } finally {
                testButton.disabled = false;
                testButton.textContent = 'Test';
            }
        });
    }
    
    const perfButton = document.getElementById('run-perf-tests-btn');
    if (perfButton) {
        perfButton.addEventListener('click', async (e) => {
            e.preventDefault();
            perfButton.disabled = true;
            perfButton.textContent = 'Running...';
            
            try {
                const { runPerformanceTests } = await import('./test/system/test-runner.js');
                await runPerformanceTests();
            } finally {
                perfButton.disabled = false;
                perfButton.textContent = 'Performance Test';
            }
        });
    }
});