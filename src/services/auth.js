/**
 * Auth-related pre-key services.
 */

import * as cryptoUtils from '@crypto/utils.js';
import * as storage from '@crypto/storage.js';
import { preKeyWorkerManager } from '@crypto/prekey-worker-manager.js';
import * as api from './api.js';

let preKeyUpdateInProgress = false;

export function storePendingPreKeyGeneration(username, passphrase, identityPrivateKey) {
  sessionStorage.setItem('pending_prekey_generation', JSON.stringify({
    username, passphrase,
    identityPrivateKey: Array.from(identityPrivateKey),
    createdAt: Date.now()
  }));
}

export async function processPendingPreKeyGeneration() {
  const taskJson = sessionStorage.getItem('pending_prekey_generation');
  if (!taskJson || preKeyUpdateInProgress) return false;

  preKeyUpdateInProgress = true;
  try {
    const task = JSON.parse(taskJson);
    if (Date.now() - task.createdAt > 5 * 60 * 1000) {
      sessionStorage.removeItem('pending_prekey_generation');
      return false;
    }

    if (!(await preKeyWorkerManager.initialize())) throw new Error('Failed to initialize pre-key worker');

    const identityPrivateKey = new Uint8Array(task.identityPrivateKey);
    const { signedKey, oneTimeKeys } = await preKeyWorkerManager.generateAllPreKeys(task.passphrase, identityPrivateKey);

    // Store to IndexedDB
    await storage.storePreKeysLocally(signedKey, oneTimeKeys, cryptoUtils.bytesToHex);

    // Upload public portions
    await uploadPreKeys(task.username, {
      signed_pre_key: {
        key_id: signedKey.keyId,
        public_key: cryptoUtils.bytesToHex(signedKey.publicKey),
        signature: cryptoUtils.bytesToHex(signedKey.signature),
        timestamp: signedKey.timestamp
      },
      one_time_pre_keys: oneTimeKeys.map(k => ({
        key_id: k.keyId,
        public_key: cryptoUtils.bytesToHex(k.publicKey)
      }))
    });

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
  if (sessionStorage.getItem('pending_prekey_generation') || preKeyUpdateInProgress) return;

  preKeyUpdateInProgress = true;
  try {
    const statusData = await api.fetchPreKeyStatus(username);
    if (statusData.status !== 'OK') return;

    const keyPair = cryptoManager.getKeyPair();
    const passphrase = storage.getStoredPassphrase();
    if (!passphrase || !keyPair) return;

    const needsSignedKey = statusData.signed_prekey_id === null ||
      (statusData.signed_prekey_timestamp &&
        Date.now() - statusData.signed_prekey_timestamp > cryptoUtils.PREKEY_CONFIG.SIGNED_KEY_ROTATION_MS);
    const needsOneTimeKeys = statusData.onetime_prekeys_count <= cryptoUtils.PREKEY_CONFIG.REPLENISH_THRESHOLD;

    if (!needsSignedKey && !needsOneTimeKeys) return;
    if (!(await preKeyWorkerManager.initialize())) return;

    if (needsSignedKey) {
      const newKeyId = (statusData.signed_prekey_id || 0) + 1;
      const newSignedKey = await preKeyWorkerManager.generateSignedPreKey(passphrase, keyPair.privateKey, newKeyId);
      await storage.storePreKeysLocally(newSignedKey, null, cryptoUtils.bytesToHex);
      await api.updateSignedPreKey(username, {
        key_id: newSignedKey.keyId,
        public_key: cryptoUtils.bytesToHex(newSignedKey.publicKey),
        signature: cryptoUtils.bytesToHex(newSignedKey.signature),
        timestamp: newSignedKey.timestamp
      });
    }

    if (needsOneTimeKeys) {
      const startId = statusData.next_onetime_key_id || 1;
      const newKeys = await preKeyWorkerManager.generateOneTimePreKeys(passphrase, startId, cryptoUtils.PREKEY_CONFIG.REPLENISH_BATCH_SIZE);
      await storage.storePreKeysLocally(null, newKeys, cryptoUtils.bytesToHex);
      await api.addOneTimePreKeys(username, newKeys.map(k => ({
        key_id: k.keyId,
        public_key: cryptoUtils.bytesToHex(k.publicKey)
      })));
    }
  } catch (error) {
    console.error('[Auth] Error checking/updating pre-keys:', error);
  } finally {
    preKeyUpdateInProgress = false;
  }
}

export function isPreKeyOperationInProgress() { return preKeyUpdateInProgress; }