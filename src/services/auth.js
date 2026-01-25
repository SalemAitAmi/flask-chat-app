/**
 * Auth-related pre-key services.
 */

import * as cryptoUtils from '@crypto/utils.js';
import { preKeyWorkerManager } from '@crypto/prekey-worker-manager.js';
import * as api from './api.js';

let preKeyUpdateInProgress = false;

export function storePendingPreKeyGeneration(username, passphrase, identityPrivateKey) {
  const task = {
    username,
    passphrase,
    identityPrivateKey: Array.from(identityPrivateKey),
    createdAt: Date.now()
  };
  sessionStorage.setItem('pending_prekey_generation', JSON.stringify(task));
}

export async function processPendingPreKeyGeneration() {
  const taskJson = sessionStorage.getItem('pending_prekey_generation');
  if (!taskJson) return false;
  if (preKeyUpdateInProgress) return false;

  preKeyUpdateInProgress = true;
  try {
    const task = JSON.parse(taskJson);
    if (Date.now() - task.createdAt > 5 * 60 * 1000) {
      sessionStorage.removeItem('pending_prekey_generation');
      return false;
    }

    const workerReady = await preKeyWorkerManager.initialize();
    if (!workerReady) throw new Error('Failed to initialize pre-key worker');

    const identityPrivateKey = new Uint8Array(task.identityPrivateKey);
    const preKeyBundle = await preKeyWorkerManager.generateAndStorePreKeys(
      task.passphrase,
      identityPrivateKey
    );

    await uploadPreKeys(task.username, preKeyBundle);
    sessionStorage.removeItem('pending_prekey_generation');
    return true;
  } catch (error) {
    console.error('[Auth] Error processing pending pre-key generation:', error);
    return false;
  } finally {
    preKeyUpdateInProgress = false;
  }
}

async function uploadPreKeys(username, preKeyBundle) {
  await api.updateSignedPreKey(username, preKeyBundle.signed_pre_key);
  await api.addOneTimePreKeys(username, preKeyBundle.one_time_pre_keys);
}

export async function checkAndUpdatePreKeys(username, cryptoManager) {
  if (sessionStorage.getItem('pending_prekey_generation')) return;
  if (preKeyUpdateInProgress) return;

  preKeyUpdateInProgress = true;
  try {
    const statusData = await api.fetchPreKeyStatus(username);
    if (statusData.status !== 'OK') return;

    const keyPair = cryptoManager.getKeyPair();
    const passphrase = cryptoUtils.getStoredE2EPassphrase();
    if (!passphrase || !keyPair) return;

    const needsSignedKey = statusData.signed_prekey_id === null ||
      (statusData.signed_prekey_timestamp &&
        Date.now() - statusData.signed_prekey_timestamp > cryptoUtils.PREKEY_CONFIG.SIGNED_KEY_ROTATION_MS);

    const needsOneTimeKeys = statusData.onetime_prekeys_count <= cryptoUtils.PREKEY_CONFIG.REPLENISH_THRESHOLD;

    if (!needsSignedKey && !needsOneTimeKeys) return;

    const workerReady = await preKeyWorkerManager.initialize();
    if (!workerReady) return;

    if (needsSignedKey) {
      const newKeyId = (statusData.signed_prekey_id || 0) + 1;
      const newSignedKey = await preKeyWorkerManager.generateSignedPreKey(
        passphrase,
        keyPair.privateKey,
        newKeyId
      );
      cryptoUtils.storePreKeysLocally(newSignedKey, null);
      await api.updateSignedPreKey(username, {
        key_id: newSignedKey.keyId,
        public_key: cryptoUtils.bytesToHex(newSignedKey.publicKey),
        signature: cryptoUtils.bytesToHex(newSignedKey.signature),
        timestamp: newSignedKey.timestamp
      });
    }

    if (needsOneTimeKeys) {
      const startId = statusData.next_onetime_key_id || 1;
      const newKeys = await preKeyWorkerManager.generateOneTimePreKeys(
        passphrase,
        startId,
        cryptoUtils.PREKEY_CONFIG.REPLENISH_BATCH_SIZE
      );
      cryptoUtils.storePreKeysLocally(null, newKeys);
      const keysForServer = newKeys.map(k => ({
        key_id: k.keyId,
        public_key: cryptoUtils.bytesToHex(k.publicKey)
      }));
      await api.addOneTimePreKeys(username, keysForServer);
    }
  } catch (error) {
    console.error('[Auth] Error checking/updating pre-keys:', error);
  } finally {
    preKeyUpdateInProgress = false;
  }
}

export function isPreKeyOperationInProgress() {
  return preKeyUpdateInProgress;
}