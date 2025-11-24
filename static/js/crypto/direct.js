/**
 * Direct chat E2E encryption class using HKDF chain.
 * Handles encryption/decryption for one-on-one conversations.
 * @module crypto/direct
 */

import { x25519 } from 'https://esm.sh/@noble/curves@1.2.0/ed25519';
import { hkdf } from 'https://esm.sh/@noble/hashes@1.3.0/hkdf';
import { chacha20poly1305 } from 'https://esm.sh/@noble/ciphers@1.3.0/chacha';
import { sha256 } from 'https://esm.sh/@noble/hashes@1.3.0/sha256';
import { hexToBytes, bytesToHex } from 'https://esm.sh/@noble/hashes@1.3.0/utils';
import { arrayBufferToBase64, base64ToArrayBuffer, importPublicKeyFromBundle, deriveKeyPairFromPassphrase, createPublicKeyBundle } from './utils.js';

/**
 * DirectChatCrypto class for managing E2E encryption in direct chats.
 */
export class DirectChatCrypto {
    constructor() {
        this.conversations = new Map();
    }

    /**
     * Compute shared secret between two users using X25519.
     * @param {Object} ourKeyPair - Our key pair with privateKey and publicKey
     * @param {Uint8Array} theirPublicKey - Their public key
     * @returns {Uint8Array} Shared secret (32 bytes)
     */
    computeSharedSecret(ourKeyPair, theirPublicKey) {
        if (!ourKeyPair?.privateKey || !theirPublicKey) {
            throw new Error("Missing keys for shared secret computation");
        }

        const sharedSecret = x25519.getSharedSecret(
            ourKeyPair.privateKey,
            theirPublicKey
        );

        return sharedSecret;
    }

    /**
     * Validate passphrase by comparing derived public key with stored key.
     * @param {string} passphrase - User passphrase
     * @param {Uint8Array} salt - Passphrase salt
     * @param {Object} publicKeyBundle - Stored public key bundle
     * @returns {boolean} True if passphrase is valid
     */
    validatePassphraseWithPublicKey(passphrase, salt, publicKeyBundle) {
        try {
            const keyPair = deriveKeyPairFromPassphrase(passphrase, salt);
            // Don't include pre-keys for validation
            const derivedBundle = createPublicKeyBundle(keyPair, null, false);
            const derivedPublicKey = derivedBundle.identity_key;
            const providedPublicKeyBytes = publicKeyBundle.identity_key;
            
            return derivedPublicKey === providedPublicKeyBytes;
        } catch (error) {
            console.error('Public key validation error:', error);
            return false;
        }
    }

    /**
     * HKDF key derivation function.
     * @param {Uint8Array} inputKeyMaterial - Input key material
     * @param {Uint8Array} salt - Salt for HKDF
     * @param {string} info - Info string for HKDF
     * @param {number} length - Output length
     * @returns {Uint8Array} Derived key
     */
    hkdfExtractAndExpand(inputKeyMaterial, salt, info, length = 32) {
        return hkdf(sha256, inputKeyMaterial, salt, info, length);
    }

    /**
     * Derive master seed for a conversation using HKDF.
     * @param {Uint8Array} sharedSecret - Shared secret
     * @param {string} chatId - Chat identifier
     * @param {Uint8Array} nonce - Chat nonce
     * @returns {Uint8Array} Master seed
     */
    deriveMasterSeed(sharedSecret, chatId, nonce) {
        const chatIdBytes = new TextEncoder().encode(chatId);
        const combinedInput = new Uint8Array(chatIdBytes.length + nonce.byteLength);
        combinedInput.set(chatIdBytes);
        combinedInput.set(nonce, chatIdBytes.length);

        const saltHash = sha256(combinedInput);
        return this.hkdfExtractAndExpand(sharedSecret, saltHash, 'PersistentChatSeed');
    }

    /**
     * Initialize conversation crypto state.
     * @param {string} conversationId - Conversation identifier
     * @param {Uint8Array} masterSeed - Master seed for conversation
     * @param {number} initialCounter - Initial message counter
     */
    initializeConversation(conversationId, masterSeed, initialCounter = 0) {
        this.conversations.set(conversationId, {
            masterSeed: masterSeed,
            currentChainKey: masterSeed,
            counter: initialCounter
        });
    }

    /**
     * Derive message key for a specific counter.
     * @param {string} conversationId - Conversation identifier
     * @param {number} counter - Message counter
     * @returns {Uint8Array} Message key
     */
    deriveMessageKey(conversationId, counter) {
        const conv = this.conversations.get(conversationId);
        if (!conv) {
            throw new Error(`Conversation ${conversationId} not initialized`);
        }

        let tempChainKey = conv.masterSeed;
        
        for (let i = 0; i < counter; i++) {
            const info = `chain${i}`;
            const salt = new TextEncoder().encode('chain update');
            tempChainKey = this.hkdfExtractAndExpand(tempChainKey, salt, info);
        }

        const info = `msg${counter}`;
        const salt = new TextEncoder().encode('message key');
        return this.hkdfExtractAndExpand(tempChainKey, salt, info);
    }

    /**
     * Encrypt a message.
     * @param {string} message - Plaintext message
     * @param {Uint8Array} messageKey - Message encryption key
     * @param {string} conversationId - Conversation identifier
     * @param {number} counter - Message counter
     * @returns {Object} Encrypted message object
     */
    encryptMessage(message, messageKey, conversationId, counter) {
        const nonce = crypto.getRandomValues(new Uint8Array(12));
        const associatedData = new TextEncoder().encode(`${conversationId}:${counter}`);
        const plaintext = new TextEncoder().encode(message);

        const tagLength = 16;
        const ciphertextWithTag = new Uint8Array(plaintext.length + tagLength);
        const ciphertextView = ciphertextWithTag.subarray(0, plaintext.length);
        ciphertextView.set(plaintext);

        const cipher = chacha20poly1305(messageKey, nonce);
        cipher.encrypt(ciphertextView, ciphertextWithTag, associatedData);

        return {
            ciphertext: arrayBufferToBase64(ciphertextWithTag),
            nonce: arrayBufferToBase64(nonce),
            algorithm: 'ChaCha20-Poly1305',
            counter: counter
        };
    }

    /**
     * Decrypt a message.
     * @param {Object} encryptedData - Encrypted message object
     * @param {Uint8Array} messageKey - Message decryption key
     * @param {string} conversationId - Conversation identifier
     * @returns {string} Decrypted plaintext message
     */
    decryptMessage(encryptedData, messageKey, conversationId) {
        const ciphertextWithTag = new Uint8Array(base64ToArrayBuffer(encryptedData.ciphertext));
        const nonce = new Uint8Array(base64ToArrayBuffer(encryptedData.nonce));
        const counter = encryptedData.counter;
        const associatedData = new TextEncoder().encode(`${conversationId}:${counter}`);

        const chacha = chacha20poly1305(messageKey, nonce);
        const plaintext = new Uint8Array(ciphertextWithTag.length - 16);
        
        try {
            chacha.decrypt(ciphertextWithTag, plaintext, associatedData);
        } catch (e) {
            throw new Error("Decryption failed: authentication tag mismatch or malformed input");
        }

        return new TextDecoder().decode(plaintext);
    }

    /**
     * Encrypt an outbound message.
     * @param {string} conversationId - Conversation identifier
     * @param {string} message - Plaintext message
     * @param {number} counter - Message counter
     * @returns {Object} Encrypted message object
     */
    encryptOutboundMessage(conversationId, message, counter) {
        const messageKey = this.deriveMessageKey(conversationId, counter);
        return this.encryptMessage(message, messageKey, conversationId, counter);
    }

    /**
     * Decrypt an inbound message.
     * @param {string} conversationId - Conversation identifier
     * @param {Object} encryptedData - Encrypted message object
     * @returns {string} Decrypted plaintext message
     */
    decryptInboundMessage(conversationId, encryptedData) {
        const messageKey = this.deriveMessageKey(conversationId, encryptedData.counter);
        return this.decryptMessage(encryptedData, messageKey, conversationId);
    }

    /**
     * Get the current counter for a conversation.
     * @param {string} conversationId - Conversation identifier
     * @returns {number} Current counter value
     */
    getCurrentCounter(conversationId) {
        const conv = this.conversations.get(conversationId);
        if (!conv) {
            throw new Error(`Conversation ${conversationId} not initialized`);
        }
        return conv.counter;
    }

    /**
     * Increment the counter after sending a message.
     * @param {string} conversationId - Conversation identifier
     */
    incrementCounter(conversationId) {
        const conv = this.conversations.get(conversationId);
        if (!conv) {
            throw new Error(`Conversation ${conversationId} not initialized`);
        }
        conv.counter++;
        console.log(`Advanced counter for conversation ${conversationId} to ${conv.counter}`);
    }

    /**
     * Set the counter to a specific value.
     * @param {string} conversationId - Conversation identifier
     * @param {number} counter - New counter value
     */
    setCounter(conversationId, counter) {
        const conv = this.conversations.get(conversationId);
        if (!conv) {
            throw new Error(`Conversation ${conversationId} not initialized`);
        }
        conv.counter = counter;
        console.log(`Set counter for conversation ${conversationId} to ${counter}`);
    }

    /**
     * Setup direct chat encryption.
     * Invokes: GET /api/e2e/public_key/{username}
     * @param {Object} keyPair - User's key pair
     * @param {string} otherUsername - Other participant's username
     * @param {string} chatId - Chat identifier
     * @param {Uint8Array} nonce - Chat nonce
     * @returns {Promise<Uint8Array>} Master seed for the conversation
     */
    async setupDirectChatCrypto(keyPair, otherUsername, chatId, nonce) {
        const pkResponse = await fetch(`/api/e2e/public_key/${otherUsername}`);
        if (pkResponse.status !== 200) {
            throw new Error(`Failed to get public key for ${otherUsername}`);
        }
        
        const pkData = await pkResponse.json();
        if (pkData.status !== 'OK') {
            throw new Error(`Invalid public key response for ${otherUsername}`);
        }
        
        const otherPublicKey = importPublicKeyFromBundle(pkData.public_key_bundle);
        const sharedSecret = this.computeSharedSecret(keyPair, otherPublicKey);
        const masterSeed = this.deriveMasterSeed(sharedSecret, chatId.toString(), nonce);
        
        return masterSeed;
    }
}