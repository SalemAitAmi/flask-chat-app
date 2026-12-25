/**
 * Singleton Socket.IO connection. Events are notifications; REST is the source of truth.
 * @module services/socket
 */
import { io } from 'socket.io-client';

let socket = null;
const rooms = new Set();

export function getSocket() {
  if (!socket || (socket.disconnected && !socket.active)) {
    if (socket) socket.removeAllListeners();
    socket = io({ reconnection: true, reconnectionAttempts: 5, reconnectionDelay: 1000, closeOnBeforeunload: true });
    socket.on('connect_error', (err) => console.error('[Socket] Connection error:', err.message));
  }
  return socket;
}

export function joinRoom(chatId) {
  if (chatId == null) return;
  rooms.add(chatId);
  getSocket().emit('join_chat', { chat_id: chatId });
}

export function leaveRoom(chatId) {
  if (socket && chatId != null) {
    socket.emit('leave_chat', { chat_id: chatId });
    rooms.delete(chatId);
  }
}

export function disconnectSocket() {
  if (!socket) return;
  socket.io.reconnection(false);
  for (const id of rooms) { try { socket.emit('leave_chat', { chat_id: id }); } catch { /* ignore */ } }
  rooms.clear();
  socket.removeAllListeners();
  socket.close();
  socket = null;
}