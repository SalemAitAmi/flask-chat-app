/**
 * Core utility functions for the application.
 * @module core/utils
 */

import { appState } from './state.js';

/**
 * Display a temporary message notification.
 * @param {string} message - Message to display
 * @param {boolean} isError - Whether this is an error message
 */
export function showMessage(message, isError = false) {
    const alertDiv = document.createElement('div');
    alertDiv.className = `fixed top-4 right-4 p-4 rounded-md z-50 ${isError ? 'bg-red-600' : 'bg-green-600'} text-white`;
    alertDiv.textContent = message;
    document.body.appendChild(alertDiv);
    setTimeout(() => {
        document.body.removeChild(alertDiv);
    }, 3000);
}

/**
 * Sync user's timezone with backend.
 * Invokes: POST /update_timezone
 */
export async function syncTimezoneWithBackend() {
    const localTz = appState.getLocalTimezone();
    if (localStorage.getItem('tz_synced') === localTz) return;

    try {
        await fetch('/update_timezone', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ timezone: localTz })
        });
        localStorage.setItem('tz_synced', localTz);
    } catch (err) {
        console.warn('Could not sync time-zone:', err);
    }
}

/**
 * Group messages by date for display.
 * @param {Array} messages - Array of message objects
 * @returns {Object} Messages grouped by date headers
 */
export function groupMessagesByDate(messages)  {
    const result = {};
    const today = new Date();
    const yesterday = new Date(today);
    yesterday.setDate(yesterday.getDate() - 1);
    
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
            dateHeader = messageDate.toLocaleDateString(undefined, { weekday: 'long' });
        } else {
            dateHeader = messageDate.toLocaleDateString();
        }
        
        if (!result[dateHeader]) {
            result[dateHeader] = [];
        }
        
        result[dateHeader].push(message);
    }
    
    return result;
}

/**
 * Escape HTML to prevent XSS attacks.
 * @param {string} str - String to escape
 * @returns {string} Escaped string
 */
export function escapeHtml(str) {
    const div = document.createElement('div');
    div.textContent = str;
    return div.innerHTML;
}