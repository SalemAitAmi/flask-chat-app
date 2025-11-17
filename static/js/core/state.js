/**
 * Centralized application state management using module closure.
 * @module core/state
 */

function createAppState() {
    const state = {
        currentUser: null,
        currentChat: null,
        socket: null
    };

    return {
        getCurrentUser() {
            return state.currentUser;
        },

        setCurrentUser(username) {
            state.currentUser = username;
        },

        getCurrentChat() {
            return state.currentChat;
        },

        setCurrentChat(chatId) {
            state.currentChat = chatId;
        },

        getSocket() {
            return state.socket;
        },

        setSocket(socket) {
            state.socket = socket;
        },

        getLocalTimezone() {
            return Intl.DateTimeFormat().resolvedOptions().timeZone;
        }
    };
}

export const appState = createAppState();