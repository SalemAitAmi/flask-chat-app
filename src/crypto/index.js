/**
 * Public surface of the crypto module. UI code imports only from here.
 * @module crypto
 */
import { createCryptoManager } from './manager/crypto-manager.js';

export { createCryptoManager };
export { buildRegistrationMaterial } from './identity/registration.js';
export { MIN_PASSPHRASE_LENGTH } from './identity/identity.js';
export { MAX_MEMBERS, MIN_MEMBERS, GROUP_THRESHOLD } from './group/constants.js';
export { CryptoError } from './errors.js';
export * as keystore from './keystore/keystore.js';

/** Singleton used by the app. */
export const cryptoManager = createCryptoManager();

/**
 * Read-only diagnostics for Playwright. Deliberately exposes no secrets and no
 * seal/open capability (docs/CLIENT-DELIVERY-AND-SHARED-BROWSERS.md §1.4).
 */
if (typeof window !== 'undefined') {
  window.cryptoStatus = Object.freeze({
    isInitialized: () => cryptoManager.isInitialized(),
    getConversation: (chatId) => cryptoManager.getConversation(chatId),
    getGroupSummary: (chatId) => cryptoManager.getGroupSummary(chatId)
  });
}