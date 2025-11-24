/**
 * Group chat E2E encryption class.
 * Handles group conversation state and key management.
 * Pre-key primitives are available via crypto/utils.js
 * Web Worker operations available via prekey-worker-manager.js
 * @module crypto/group
 */

import * as cryptoUtils from './utils.js';

/**
 * GroupChatCrypto class for managing E2E encryption in group chats.
 * Handles group conversation state. Pre-key generation/verification
 * functions are available via cryptoUtils module.
 */
export class GroupChatCrypto {
    constructor() {
        this.conversations = new Map();
    }

    // Delegate to cryptoUtils for backward compatibility
    // These are synchronous versions - for async worker-based generation,
    // use preKeyWorkerManager directly
    
    generateSignedPreKey(passphrase, identityPrivateKey, keyId) {
        return cryptoUtils.generateSignedPreKey(passphrase, identityPrivateKey, keyId);
    }

    generateOneTimePreKeys(passphrase, startId, count) {
        return cryptoUtils.generateOneTimePreKeys(passphrase, startId, count);
    }

    storePreKeysLocally(signedPreKey, oneTimePreKeys) {
        return cryptoUtils.storePreKeysLocally(signedPreKey, oneTimePreKeys);
    }

    getStoredPrivateKey(type, keyId) {
        return cryptoUtils.getStoredPrivateKey(type, keyId);
    }

    removeUsedOneTimeKey(keyId) {
        return cryptoUtils.removeUsedOneTimeKey(keyId);
    }

    verifySignedPreKey(signedPreKey, identityPublicKey) {
        return cryptoUtils.verifySignedPreKey(signedPreKey, identityPublicKey);
    }

    clearStoredPreKeys() {
        return cryptoUtils.clearStoredPreKeys();
    }
}