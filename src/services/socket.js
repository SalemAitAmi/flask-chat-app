/**
 * Singleton Socket.IO connection for SPA lifecycle.
 * @module services/socket
 */
import { io } from 'socket.io-client';

let socket = null;
const rooms = new Set();

export function getSocket() {
  if (!socket || socket.disconnected && !socket.active) {
    // Only create a new socket if one doesn't exist or the old one
    // is fully terminated (not just temporarily disconnected)
    if (socket) {
      socket.removeAllListeners();
    }
    socket = io({
      reconnection: true,
      reconnectionAttempts: 5,
      reconnectionDelay: 1000,
      // Ensure clean close on page unload
      closeOnBeforeunload: true
    });
    socket.on('connect_error', (err) =>
      console.error('[Socket] Connection error:', err.message)
    );
  }
  return socket;
}

export function trackRoom(chatId) {
  if (chatId != null) rooms.add(chatId);
}

export function leaveRoom(chatId) {
  if (socket && chatId != null) {
    socket.emit('leave_chat', { chat_id: chatId });
    rooms.delete(chatId);
  }
}

export function disconnectSocket() {
  if (!socket) return;
  // Stop reconnection before emitting leave events
  socket.io.reconnection(false);
  for (const id of rooms) {
    try { socket.emit('leave_chat', { chat_id: id }); } catch {}
  }
  rooms.clear();
  socket.removeAllListeners();
  // Use close() instead of disconnect() to ensure the underlying
  // transport is torn down cleanly, preventing "Invalid frame header"
  socket.close();
  socket = null;
}

export function isConnected() {
  return socket?.connected ?? false;
}