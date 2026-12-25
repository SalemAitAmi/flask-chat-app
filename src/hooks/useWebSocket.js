import { useEffect, useRef } from 'react';
import { getSocket, joinRoom, leaveRoom } from '@services/socket.js';

/**
 * Subscribe to a chat room. `handlers` may contain:
 *   onNewMessage(data), onEpoch(data), onRemoved(data), onRenamed(data)
 * All events are filtered to `chatId`.
 */
export function useWebSocket(chatId, handlers) {
  const ref = useRef(handlers);
  useEffect(() => { ref.current = handlers; }, [handlers]);

  useEffect(() => {
    if (!chatId) return undefined;
    const socket = getSocket();
    const forChat = (fn) => (data) => { if (data?.chat_id === chatId) ref.current?.[fn]?.(data); };
    const onConnect = () => joinRoom(chatId);
    const subs = [
      ['new_message', forChat('onNewMessage')],
      ['chat_epoch', forChat('onEpoch')],
      ['removed_from_chat', forChat('onRemoved')],
      ['chat_renamed', forChat('onRenamed')]
    ];
    if (socket.connected) onConnect();
    socket.on('connect', onConnect);
    subs.forEach(([event, fn]) => socket.on(event, fn));
    return () => {
      socket.off('connect', onConnect);
      subs.forEach(([event, fn]) => socket.off(event, fn));
      leaveRoom(chatId);
    };
  }, [chatId]);
}