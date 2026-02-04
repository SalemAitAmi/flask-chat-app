/**
 * Singleton Socket.IO connection for SPA lifecycle.
 * @module services/socket
 */
import { io } from 'socket.io-client';

let socket = null;
const rooms = new Set();

export function getSocket() {
  if (!socket) {
    socket = io({ reconnection: true, reconnectionAttempts: 5, reconnectionDelay: 1000 });
    socket.on('connect_error', (err) => console.error('[Socket] Connection error:', err.message));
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
  for (const id of rooms) {
    try { socket.emit('leave_chat', { chat_id: id }); } catch {}
  }
  rooms.clear();
  socket.removeAllListeners();
  socket.disconnect();
  socket = null;
}

export function isConnected() {
  return socket?.connected ?? false;
}