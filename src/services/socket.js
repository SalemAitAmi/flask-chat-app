/**
 * Singleton Socket.IO connection for SPA lifecycle.
 * @module services/socket
 */
import { io } from 'socket.io-client';

let socket = null;

export function getSocket() {
  if (!socket) {
    socket = io();
    socket.on('connect_error', (err) =>
      console.error('[Socket] Connection error:', err.message)
    );
  }
  return socket;
}

export function disconnectSocket() {
  if (socket) {
    socket.disconnect();
    socket = null;
  }
}