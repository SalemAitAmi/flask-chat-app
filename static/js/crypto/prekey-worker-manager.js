/**
 * Manager for pre-key generation Web Worker.
 * Provides a promise-based interface to the worker.
 * Persists across page navigations using a singleton pattern.
 * @module crypto/prekey-worker-manager
 */

import { bytesToHex, hexToBytes, storePreKeysLocally, PREKEY_CONFIG } from './utils.js';

// Worker log prefix for visual distinction (manager-side)
const LOG_PREFIX = '🔑 [PreKeyManager]';

/**
 * Log info message with manager prefix.
 */
function logInfo(...args) {
    console.log(`%c${LOG_PREFIX}`, 'color: #3b82f6; font-weight: bold', ...args);
}

/**
 * Log success message with manager prefix.
 */
function logSuccess(...args) {
    console.log(`%c${LOG_PREFIX} ✓`, 'color: #22c55e; font-weight: bold', ...args);
}

/**
 * Log error message with manager prefix.
 */
function logError(...args) {
    console.error(`%c${LOG_PREFIX} ✗`, 'color: #ef4444; font-weight: bold', ...args);
}

/**
 * Log warning message with manager prefix.
 */
function logWarn(...args) {
    console.warn(`%c${LOG_PREFIX} ⚠`, 'color: #f59e0b; font-weight: bold', ...args);
}

/**
 * PreKeyWorkerManager - Manages communication with the pre-key generation worker.
 */
class PreKeyWorkerManager {
    constructor() {
        this.worker = null;
        this.pendingRequests = new Map();
        this.requestIdCounter = 0;
        this.isInitialized = false;
        this.initializationPromise = null;
    }
    
    /**
     * Initialize the Web Worker.
     * Returns existing initialization promise if already in progress.
     * @returns {Promise<boolean>} True if initialization succeeded
     */
    async initialize() {
        // Return existing promise if initialization is in progress
        if (this.initializationPromise) {
            return this.initializationPromise;
        }
        
        if (this.isInitialized && this.worker) {
            logInfo('Worker already initialized');
            return true;
        }
        
        this.initializationPromise = this._doInitialize();
        
        try {
            const result = await this.initializationPromise;
            return result;
        } finally {
            this.initializationPromise = null;
        }
    }
    
    /**
     * Internal initialization logic.
     */
    async _doInitialize() {
        try {
            logInfo('Initializing pre-key worker...');
            
            // Create worker with module type for ES module imports
            this.worker = new Worker(
                new URL('./prekey-worker.js', import.meta.url),
                { type: 'module' }
            );
            
            // Set up message handler
            this.worker.onmessage = (e) => this.handleWorkerMessage(e);
            
            // Set up error handler
            this.worker.onerror = (e) => {
                logError('Worker error:', e.message);
                // Reject all pending requests
                for (const [requestId, { reject }] of this.pendingRequests) {
                    reject(new Error(`Worker error: ${e.message}`));
                }
                this.pendingRequests.clear();
            };
            
            // Test worker with ping
            await this.sendRequest('ping', {}, 10000);  // 10 second timeout for ping
            
            this.isInitialized = true;
            logSuccess('Pre-key worker initialized successfully');
            return true;
            
        } catch (error) {
            logError('Failed to initialize worker:', error);
            this.isInitialized = false;
            this.worker = null;
            return false;
        }
    }
    
    /**
     * Handle messages from the worker.
     */
    handleWorkerMessage(e) {
        const { type, requestId, error, ...data } = e.data;
        
        if (type === 'error') {
            logError(`Worker reported error for request ${requestId}:`, error);
            const pending = this.pendingRequests.get(requestId);
            if (pending) {
                pending.reject(new Error(error));
                this.pendingRequests.delete(requestId);
            }
            return;
        }
        
        const pending = this.pendingRequests.get(requestId);
        if (pending) {
            pending.resolve({ type, ...data });
            this.pendingRequests.delete(requestId);
        } else if (requestId !== undefined) {
            logWarn(`Received response for unknown request: ${requestId}`);
        }
    }
    
    /**
     * Send a request to the worker and wait for response.
     * @param {string} type - Message type
     * @param {Object} data - Message data
     * @param {number} timeout - Timeout in milliseconds (default: 5 minutes for key generation)
     * @returns {Promise<Object>} Worker response
     */
    sendRequest(type, data, timeout = 300000) {
        return new Promise((resolve, reject) => {
            if (!this.worker) {
                reject(new Error('Worker not initialized'));
                return;
            }
            
            const requestId = ++this.requestIdCounter;
            
            // Set up timeout
            const timeoutId = setTimeout(() => {
                this.pendingRequests.delete(requestId);
                logError(`Request ${type} (${requestId}) timed out after ${timeout}ms`);
                reject(new Error(`Worker request ${type} timed out after ${timeout}ms`));
            }, timeout);
            
            // Store pending request
            this.pendingRequests.set(requestId, {
                resolve: (result) => {
                    clearTimeout(timeoutId);
                    resolve(result);
                },
                reject: (error) => {
                    clearTimeout(timeoutId);
                    reject(error);
                }
            });
            
            // Send message to worker
            this.worker.postMessage({ type, requestId, ...data });
        });
    }
    
    /**
     * Generate a signed pre-key in the worker.
     * @param {string} passphrase - E2E passphrase
     * @param {Uint8Array} identityPrivateKey - Identity private key for signing
     * @param {number} keyId - Key identifier
     * @returns {Promise<Object>} Generated signed pre-key
     */
    async generateSignedPreKey(passphrase, identityPrivateKey, keyId) {
        await this.ensureInitialized();
        
        logInfo(`Requesting signed pre-key generation (keyId: ${keyId})...`);
        
        const response = await this.sendRequest('generateSignedPreKey', {
            passphrase,
            identityPrivateKey: Array.from(identityPrivateKey),
            keyId
        });
        
        // Convert arrays back to Uint8Array
        const key = {
            keyId: response.key.keyId,
            publicKey: new Uint8Array(response.key.publicKey),
            privateKey: new Uint8Array(response.key.privateKey),
            signature: new Uint8Array(response.key.signature),
            timestamp: response.key.timestamp
        };
        
        logSuccess(`Signed pre-key received (keyId: ${key.keyId})`);
        return key;
    }
    
    /**
     * Generate one-time pre-keys in the worker.
     * @param {string} passphrase - E2E passphrase
     * @param {number} startId - Starting key ID
     * @param {number} count - Number of keys to generate
     * @returns {Promise<Array>} Generated one-time pre-keys
     */
    async generateOneTimePreKeys(passphrase, startId, count) {
        await this.ensureInitialized();
        
        logInfo(`Requesting ${count} one-time pre-keys (startId: ${startId})...`);
        
        const response = await this.sendRequest('generateOneTimePreKeys', {
            passphrase,
            startId,
            count
        });
        
        // Convert arrays back to Uint8Array
        const keys = new Array(response.keys.length);
        for (let i = 0; i < response.keys.length; i++) {
            const k = response.keys[i];
            keys[i] = {
                keyId: k.keyId,
                publicKey: new Uint8Array(k.publicKey),
                privateKey: new Uint8Array(k.privateKey),
                timestamp: k.timestamp
            };
        }
        
        logSuccess(`Received ${keys.length} one-time pre-keys`);
        return keys;
    }
    
    /**
     * Generate all pre-keys for registration (signed + one-time).
     * @param {string} passphrase - E2E passphrase
     * @param {Uint8Array} identityPrivateKey - Identity private key for signing
     * @param {number} signedKeyId - Signed pre-key ID (default: 1)
     * @param {number} otpStartId - One-time pre-key start ID (default: 1)
     * @param {number} otpCount - Number of one-time pre-keys (default from config)
     * @returns {Promise<Object>} Object with signedKey and oneTimeKeys
     */
    async generateAllPreKeys(passphrase, identityPrivateKey, signedKeyId = 1, otpStartId = 1, otpCount = PREKEY_CONFIG.INITIAL_ONETIME_KEYS) {
        await this.ensureInitialized();
        
        logInfo('Requesting all pre-keys for registration...');
        
        const response = await this.sendRequest('generateAllPreKeys', {
            passphrase,
            identityPrivateKey: Array.from(identityPrivateKey),
            keyId: signedKeyId,
            startId: otpStartId,
            count: otpCount
        });
        
        // Convert signed key
        const signedKey = {
            keyId: response.signedKey.keyId,
            publicKey: new Uint8Array(response.signedKey.publicKey),
            privateKey: new Uint8Array(response.signedKey.privateKey),
            signature: new Uint8Array(response.signedKey.signature),
            timestamp: response.signedKey.timestamp
        };
        
        // Convert one-time keys
        const oneTimeKeys = new Array(response.oneTimeKeys.length);
        for (let i = 0; i < response.oneTimeKeys.length; i++) {
            const k = response.oneTimeKeys[i];
            oneTimeKeys[i] = {
                keyId: k.keyId,
                publicKey: new Uint8Array(k.publicKey),
                privateKey: new Uint8Array(k.privateKey),
                timestamp: k.timestamp
            };
        }
        
        logSuccess(`All pre-keys received: 1 signed + ${oneTimeKeys.length} one-time`);
        
        return { signedKey, oneTimeKeys };
    }
    
    /**
     * Generate pre-keys, store locally, and return formatted bundle for server.
     * Convenience method that handles the full workflow.
     * @param {string} passphrase - E2E passphrase
     * @param {Uint8Array} identityPrivateKey - Identity private key
     * @returns {Promise<Object>} Public key bundle ready for server
     */
    async generateAndStorePreKeys(passphrase, identityPrivateKey) {
        const { signedKey, oneTimeKeys } = await this.generateAllPreKeys(
            passphrase,
            identityPrivateKey
        );
        
        // Store private portions locally
        storePreKeysLocally(signedKey, oneTimeKeys);
        logSuccess('Pre-key private portions stored locally');
        
        // Format for server (public portions only)
        const bundle = {
            signed_pre_key: {
                key_id: signedKey.keyId,
                public_key: bytesToHex(signedKey.publicKey),
                signature: bytesToHex(signedKey.signature),
                timestamp: signedKey.timestamp
            },
            one_time_pre_keys: new Array(oneTimeKeys.length)
        };
        
        for (let i = 0; i < oneTimeKeys.length; i++) {
            bundle.one_time_pre_keys[i] = {
                key_id: oneTimeKeys[i].keyId,
                public_key: bytesToHex(oneTimeKeys[i].publicKey)
            };
        }
        
        return bundle;
    }
    
    /**
     * Ensure the worker is initialized before proceeding.
     * @throws {Error} If initialization fails
     */
    async ensureInitialized() {
        if (!this.isInitialized || !this.worker) {
            const success = await this.initialize();
            if (!success) {
                throw new Error('Failed to initialize pre-key worker');
            }
        }
    }
    
    /**
     * Check if worker is currently initialized and ready.
     * @returns {boolean}
     */
    isReady() {
        return this.isInitialized && this.worker !== null;
    }
    
    /**
     * Get count of pending requests.
     * @returns {number}
     */
    getPendingRequestCount() {
        return this.pendingRequests.size;
    }
    
    /**
     * Terminate the worker.
     */
    terminate() {
        if (this.worker) {
            logInfo('Terminating worker...');
            this.worker.terminate();
            this.worker = null;
            this.isInitialized = false;
            this.initializationPromise = null;
            
            // Reject all pending requests
            for (const [requestId, { reject }] of this.pendingRequests) {
                reject(new Error('Worker terminated'));
            }
            this.pendingRequests.clear();
            
            logSuccess('Worker terminated');
        }
    }
}

// Export singleton instance
export const preKeyWorkerManager = new PreKeyWorkerManager();