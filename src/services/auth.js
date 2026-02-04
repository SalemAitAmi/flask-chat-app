/**
 * Auth-related pre-key services.
 * @module services/auth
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
  const json = sessionStorage.getItem('pending_prekey_generation');
  if (!json || preKeyUpdateInProgress) return false;

  preKeyUpdateInProgress = true;
  try {
    const task = JSON.parse(json);
    if (Date.now() - task.createdAt > 5 * 60 * 1000) {
      sessionStorage.removeItem('pending_prekey_generation');
      return false;
    }

    if (!(await preKeyWorkerManager.initialize())) throw new Error('Worker init failed');

    const privKey = new Uint8Array(task.identityPrivateKey);
    const { signedKey, oneTimeKeys } = await preKeyWorkerManager.generateAllPreKeys(task.passphrase, privKey);

    await storage.storePreKeysLocally(signedKey, oneTimeKeys, cryptoUtils.bytesToHex, task.username);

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
    console.error('[Auth] Pending pre-key generation error:', error);
    return false;
  } finally {
    preKeyUpdateInProgress = false;
  }
}

async function uploadPreKeys(username, bundle) {
  await api.updateSignedPreKey(username, bundle.signed_pre_key);
  await api.addOneTimePreKeys(username, bundle.one_time_pre_keys);
}

export async function checkAndUpdatePreKeys(username, cryptoManager) {
  if (sessionStorage.getItem('pending_prekey_generation') || preKeyUpdateInProgress) return;

  preKeyUpdateInProgress = true;
  try {
    const status = await api.fetchPreKeyStatus(username);
    if (status.status !== 'OK') return;

    const keyPair = cryptoManager.getKeyPair();
    const passphrase = await storage.getStoredPassphrase(username);
    if (!passphrase || !keyPair) return;

    const needsSigned = status.signed_prekey_id === null ||
      (status.signed_prekey_timestamp &&
        Date.now() - status.signed_prekey_timestamp > cryptoUtils.PREKEY_CONFIG.SIGNED_KEY_ROTATION_MS);
    const needsOTK = status.onetime_prekeys_count <= cryptoUtils.PREKEY_CONFIG.REPLENISH_THRESHOLD;

    if (!needsSigned && !needsOTK) return;
    if (!(await preKeyWorkerManager.initialize())) return;

    if (needsSigned) {
      const newId = (status.signed_prekey_id || 0) + 1;
      const spk = await preKeyWorkerManager.generateSignedPreKey(passphrase, keyPair.privateKey, newId);
      await storage.storePreKeysLocally(spk, null, cryptoUtils.bytesToHex, username);
      await api.updateSignedPreKey(username, {
        key_id: spk.keyId, public_key: cryptoUtils.bytesToHex(spk.publicKey),
        signature: cryptoUtils.bytesToHex(spk.signature), timestamp: spk.timestamp
      });
    }

    if (needsOTK) {
      const start = status.next_onetime_key_id || 1;
      const keys = await preKeyWorkerManager.generateOneTimePreKeys(passphrase, start, cryptoUtils.PREKEY_CONFIG.REPLENISH_BATCH_SIZE);
      await storage.storePreKeysLocally(null, keys, cryptoUtils.bytesToHex, username);
      await api.addOneTimePreKeys(username, keys.map(k => ({
        key_id: k.keyId, public_key: cryptoUtils.bytesToHex(k.publicKey)
      })));
    }
  } catch (error) {
    console.error('[Auth] Pre-key update error:', error);
  } finally {
    preKeyUpdateInProgress = false;
  }
}

export function isPreKeyOperationInProgress() { return preKeyUpdateInProgress; }