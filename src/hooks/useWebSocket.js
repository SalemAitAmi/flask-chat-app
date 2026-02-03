import { useEffect, useRef } from 'react';
import { getSocket } from '@services/socket.js';
import { useApp } from '@context/AppContext.jsx';
import { useCrypto } from '@context/CryptoContext.jsx';
import { hexToBytes, bytesToHex } from '@crypto/utils.js';
import * as storage from '@crypto/storage.js';

export function useWebSocket(chatId, onNewMessage) {
  const { setSocket } = useApp();
  const { cryptoManager } = useCrypto();
  const messageRef = useRef(onNewMessage);

  useEffect(() => { messageRef.current = onNewMessage; }, [onNewMessage]);

  useEffect(() => {
    if (!chatId) return;

    const socket = getSocket();
    setSocket(socket);

    const onConnect = () => socket.emit('join_chat', { chat_id: chatId });

    const onMessage = (data) => {
      if (data.chat_id === chatId) messageRef.current?.(data);
    };

    const onTreeUpdate = async (data) => {
      if (data.chat_id !== chatId) return;
      if (data.updated_by === cryptoManager.getUsername()) return;
      try {
        const groupCrypto = cryptoManager.getGroupCrypto();
        const myKeyPair = cryptoManager.getKeyPair();
        const username = cryptoManager.getUsername();
        if (!myKeyPair || !username) return;

        const myKeys = { memberId: username, identityPrivate: myKeyPair.privateKey };
        const proxy = data.tree_state?.tree?.proxyBranches?.[username];
        if (proxy) {
          if (proxy.usedSignedPreKeyId != null) {
            let k = await storage.getStoredPrivateKey('signed', proxy.usedSignedPreKeyId, hexToBytes);
            if (!k) {
              // Fallback to legacy localStorage
              const { getStoredPrivateKey: legacyGet } = await import('@crypto/utils.js');
              k = legacyGet('signed', proxy.usedSignedPreKeyId);
              if (k) await storage.storeSignedPreKey(proxy.usedSignedPreKeyId, bytesToHex(k));
            }
            if (k) myKeys.signedPreKeyPrivate = k;
          }
          if (proxy.usedPreKeyId != null) {
            let k = await storage.getStoredPrivateKey('oneTime', proxy.usedPreKeyId, hexToBytes);
            if (!k) {
              const { getStoredPrivateKey: legacyGet } = await import('@crypto/utils.js');
              k = legacyGet('oneTime', proxy.usedPreKeyId);
              if (k) await storage.storeOneTimePreKey(proxy.usedPreKeyId, bytesToHex(k));
            }
            if (k) {
              myKeys.oneTimePreKeyPrivate = k;
              await storage.removeUsedOneTimeKey(proxy.usedPreKeyId);
            }
          }
        }
        groupCrypto.processTreeUpdate(data.chat_id.toString(), data.tree_state, myKeys);
      } catch (error) {
        console.error('[WebSocket] Error processing tree update:', error);
      }
    };

    if (socket.connected) onConnect();
    socket.on('connect', onConnect);
    socket.on('new_message', onMessage);
    socket.on('group_tree_update', onTreeUpdate);

    return () => {
      socket.off('connect', onConnect);
      socket.off('new_message', onMessage);
      socket.off('group_tree_update', onTreeUpdate);
    };
  }, [chatId, setSocket, cryptoManager]);

  return getSocket();
}