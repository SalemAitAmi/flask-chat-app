import { useEffect, useRef, useCallback } from 'react';
import { getSocket, trackRoom, leaveRoom } from '@services/socket.js';
import { useApp } from '@context/AppContext.jsx';
import { useCrypto } from '@context/CryptoContext.jsx';
import { hexToBytes } from '@crypto/utils.js';
import * as storage from '@crypto/storage.js';

export function useWebSocket(chatId, onNewMessage) {
  const { setSocket } = useApp();
  const { cryptoManager } = useCrypto();
  const msgRef = useRef(onNewMessage);

  useEffect(() => { msgRef.current = onNewMessage; }, [onNewMessage]);

  const onTreeUpdate = useCallback(async (data) => {
    if (data.chat_id !== chatId) return;
    const username = cryptoManager.getUsername();
    if (data.updated_by === username) return;

    try {
      const myKeyPair = cryptoManager.getKeyPair();
      if (!myKeyPair || !username) return;

      const myKeys = { memberId: username, identityPrivate: myKeyPair.privateKey };
      const proxy = data.tree_state?.tree?.proxyBranches?.[username];

      if (proxy) {
        if (proxy.usedSignedPreKeyId != null) {
          const k = await storage.getStoredPrivateKey('signed', proxy.usedSignedPreKeyId, hexToBytes, username);
          if (k) myKeys.signedPreKeyPrivate = k;
        }
        if (proxy.usedPreKeyId != null) {
          const k = await storage.getStoredPrivateKey('oneTime', proxy.usedPreKeyId, hexToBytes, username);
          if (k) {
            myKeys.oneTimePreKeyPrivate = k;
            await storage.removeUsedOneTimeKey(proxy.usedPreKeyId, username);
          }
        }
      }

      cryptoManager.getGroupCrypto().processTreeUpdate(data.chat_id.toString(), data.tree_state, myKeys);
    } catch (err) {
      console.error('[WebSocket] Tree update error:', err);
    }
  }, [chatId, cryptoManager]);

  useEffect(() => {
    if (!chatId) return;
    const socket = getSocket();
    setSocket(socket);

    const onConnect = () => { socket.emit('join_chat', { chat_id: chatId }); trackRoom(chatId); };
    const onMsg = (data) => { if (data.chat_id === chatId) msgRef.current?.(data); };

    if (socket.connected) onConnect();
    socket.on('connect', onConnect);
    socket.on('new_message', onMsg);
    socket.on('group_tree_update', onTreeUpdate);

    return () => {
      socket.off('connect', onConnect);
      socket.off('new_message', onMsg);
      socket.off('group_tree_update', onTreeUpdate);
      leaveRoom(chatId);
    };
  }, [chatId, setSocket, onTreeUpdate]);

  return getSocket();
}