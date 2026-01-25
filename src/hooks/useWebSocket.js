import { useEffect, useRef, useCallback } from 'react';
import { io } from 'socket.io-client';
import { useApp } from '@context/AppContext.jsx';
import { useCrypto } from '@context/CryptoContext.jsx';
import * as cryptoUtils from '@crypto/utils.js';

export function useWebSocket(chatId, onNewMessage) {
  const { setSocket } = useApp();
  const { cryptoManager } = useCrypto();
  const socketRef = useRef(null);

  const handleNewMessage = useCallback(async (data) => {
    if (data.chat_id === chatId && onNewMessage) {
      onNewMessage(data);
    }
  }, [chatId, onNewMessage]);

  const handleTreeUpdate = useCallback(async (data) => {
    if (data.chat_id !== chatId) return;
    try {
      const groupCrypto = cryptoManager.getGroupCrypto();
      const myKeyPair = cryptoManager.getKeyPair();
      const username = cryptoManager.getUsername();
      if (!myKeyPair || !username) return;

      const myKeys = { memberId: username, identityPrivate: myKeyPair.privateKey };
      if (data.tree_state?.tree?.proxyBranches?.[username]) {
        const proxy = data.tree_state.tree.proxyBranches[username];
        if (proxy.usedSignedPreKeyId) {
          const signedPriv = cryptoUtils.getStoredPrivateKey('signed', proxy.usedSignedPreKeyId);
          if (signedPriv) myKeys.signedPreKeyPrivate = signedPriv;
        }
        if (proxy.usedPreKeyId) {
          const otpPriv = cryptoUtils.getStoredPrivateKey('oneTime', proxy.usedPreKeyId);
          if (otpPriv) {
            myKeys.oneTimePreKeyPrivate = otpPriv;
            cryptoUtils.removeUsedOneTimeKey(proxy.usedPreKeyId);
          }
        }
      }
      groupCrypto.processTreeUpdate(data.chat_id.toString(), data.tree_state, myKeys);
    } catch (error) {
      console.error('[WebSocket] Error processing tree update:', error);
    }
  }, [chatId, cryptoManager]);

  useEffect(() => {
    if (!chatId) return;

    const socket = io();
    socketRef.current = socket;
    setSocket(socket);

    socket.on('connect', () => {
      socket.emit('join_chat', { chat_id: chatId });
    });

    socket.on('new_message', handleNewMessage);
    socket.on('group_tree_update', handleTreeUpdate);

    return () => {
      socket.disconnect();
      socketRef.current = null;
    };
  }, [chatId, setSocket, handleNewMessage, handleTreeUpdate]);

  return socketRef.current;
}