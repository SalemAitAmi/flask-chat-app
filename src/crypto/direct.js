/**
 * Direct chat E2E encryption class using HKDF chain.
 * @module crypto/direct
 */

import { x25519 } from '@noble/curves/ed25519';
import { hkdf } from '@noble/hashes/hkdf';
import { chacha20poly1305 } from '@noble/ciphers/chacha';
import { sha256 } from '@noble/hashes/sha256';
import { arrayBufferToBase64, base64ToArrayBuffer, importPublicKeyFromBundle, deriveKeyPairFromPassphrase, createPublicKeyBundle } from './utils.js';

export class DirectChatCrypto {
    constructor() {
        this.conversations = new Map();
    }

    computeSharedSecret(ourKeyPair, theirPublicKey) {
        if (!ourKeyPair?.privateKey || !theirPublicKey) {
            throw new Error("Missing keys for shared secret computation");
        }
        return x25519.getSharedSecret(ourKeyPair.privateKey, theirPublicKey);
    }

    validatePassphraseWithPublicKey(passphrase, salt, publicKeyBundle) {
        try {
            const keyPair = deriveKeyPairFromPassphrase(passphrase, salt);
            const derivedBundle = createPublicKeyBundle(keyPair, null, false);
            return derivedBundle.identity_key === publicKeyBundle.identity_key;
        } catch (error) {
            console.error('Public key validation error:', error);
            return false;
        }
    }

    hkdfExtractAndExpand(inputKeyMaterial, salt, info, length = 32) {
        return hkdf(sha256, inputKeyMaterial, salt, info, length);
    }

    deriveMasterSeed(sharedSecret, chatId, nonce) {
        const chatIdBytes = new TextEncoder().encode(chatId);
        const combinedInput = new Uint8Array(chatIdBytes.length + nonce.byteLength);
        combinedInput.set(chatIdBytes);
        combinedInput.set(nonce, chatIdBytes.length);
        const saltHash = sha256(combinedInput);
        return this.hkdfExtractAndExpand(sharedSecret, saltHash, 'PersistentChatSeed');
    }

    initializeConversation(conversationId, masterSeed, initialCounter = 0) {
        this.conversations.set(conversationId, {
            masterSeed: masterSeed,
            currentChainKey: masterSeed,
            counter: initialCounter
        });
    }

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

    encryptMessage(message, messageKey, conversationId, counter) {
        const nonce = crypto.getRandomValues(new Uint8Array(12));
        const associatedData = new TextEncoder().encode(`${conversationId}:${counter}`);
        const plaintext = new TextEncoder().encode(message);

        const ciphertextWithTag = new Uint8Array(plaintext.length + 16);
        ciphertextWithTag.set(plaintext);

        const cipher = chacha20poly1305(messageKey, nonce);
        cipher.encrypt(ciphertextWithTag.subarray(0, plaintext.length), ciphertextWithTag, associatedData);

        return {
            ciphertext: arrayBufferToBase64(ciphertextWithTag),
            nonce: arrayBufferToBase64(nonce),
            algorithm: 'ChaCha20-Poly1305',
            counter: counter
        };
    }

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

    encryptOutboundMessage(conversationId, message, counter) {
        const messageKey = this.deriveMessageKey(conversationId, counter);
        return this.encryptMessage(message, messageKey, conversationId, counter);
    }

    decryptInboundMessage(conversationId, encryptedData) {
        const messageKey = this.deriveMessageKey(conversationId, encryptedData.counter);
        return this.decryptMessage(encryptedData, messageKey, conversationId);
    }

    getCurrentCounter(conversationId) {
        const conv = this.conversations.get(conversationId);
        if (!conv) throw new Error(`Conversation ${conversationId} not initialized`);
        return conv.counter;
    }

    incrementCounter(conversationId) {
        const conv = this.conversations.get(conversationId);
        if (!conv) throw new Error(`Conversation ${conversationId} not initialized`);
        conv.counter++;
    }

    setCounter(conversationId, counter) {
        const conv = this.conversations.get(conversationId);
        if (!conv) throw new Error(`Conversation ${conversationId} not initialized`);
        conv.counter = counter;
    }

    /**
     * Setup direct chat encryption.
     * @param {Object} keyPair - User's key pair
     * @param {string} otherUsername - Other participant's username
     * @param {string} chatId - Chat identifier
     * @param {Uint8Array} nonce - Chat nonce
     * @param {Object} otherPublicKeyBundle - The other user's public key bundle (pre-fetched)
     * @returns {Uint8Array} Master seed for the conversation
     */
    setupDirectChatCrypto(keyPair, otherUsername, chatId, nonce, otherPublicKeyBundle) {
        if (!otherPublicKeyBundle) {
            throw new Error(`No public key bundle provided for ${otherUsername}`);
        }
        const otherPublicKey = importPublicKeyFromBundle(otherPublicKeyBundle);
        const sharedSecret = this.computeSharedSecret(keyPair, otherPublicKey);
        return this.deriveMasterSeed(sharedSecret, chatId.toString(), nonce);
    }
}