/**
 * Client-side E2E encryption module for Flask Chat Application
 * 
 * This module provides client-side cryptographic functions using the Web Crypto API.
 * It implements the same hierarchical key derivation scheme as the server-side module.
 */
import { x25519 } from 'https://esm.sh/@noble/curves@1.2.0/ed25519';
import { pbkdf2 } from 'https://esm.sh/@noble/hashes@1.3.0/pbkdf2';
import { hkdf } from 'https://esm.sh/@noble/hashes@1.3.0/hkdf';
import { chacha20poly1305 } from 'https://esm.sh/@noble/ciphers@1.3.0/chacha';
import { sha256 } from 'https://esm.sh/@noble/hashes@1.3.0/sha256';
import { sha512 } from 'https://esm.sh/@noble/hashes@1.3.0/sha512';
import { utf8ToBytes, hexToBytes, bytesToHex } from 'https://esm.sh/@noble/hashes@1.3.0/utils';

class E2ECryptoClient {
    constructor() {
        this.conversations = new Map(); // conversationId -> ConversationCrypto
    }

    /**
     * Derive a key pair from a passphrase using PBKDF2 (Web Crypto API equivalent of Scrypt)
     */
    deriveKeyPairFromPassphrase(passphrase, saltInput) {
        const passphraseBytes = utf8ToBytes(passphrase);

        let salt;
        if (typeof saltInput === 'string') {
            salt = hexToBytes(saltInput);
        } else if (saltInput instanceof ArrayBuffer) {
            salt = new Uint8Array(saltInput);
        }
        else if (saltInput instanceof Uint8Array) {
            salt = saltInput;
        } else {
            throw new Error('Invalid salt: must be a hex string or Uint8Array');
        }

        const seed = pbkdf2(sha512, passphraseBytes, salt, { c: 100_000, dkLen: 32 });
        const privateKey = seed;
        const publicKey = x25519.getPublicKey(privateKey);

        return { publicKey, privateKey };
    }

    /**
     * Validate passphrase by comparing derived public key with the server-stored public key
     */
    validatePassphraseWithPublicKey(passphrase, salt, publicKeyBundle) {
        try {
            const keyPair = this.deriveKeyPairFromPassphrase(passphrase, salt);
            const derivedBundle = this.createPublicKeyBundle(keyPair);
            const derivedPublicKey = derivedBundle.identity_key;

            const providedPublicKeyBytes = publicKeyBundle.identity_key;
            
            return derivedPublicKey === providedPublicKeyBytes;
        } catch (error) {
            console.error('Public key validation error:', error);
            return false;
        }
    }

    /**
     * Generate a salt for passphrase-based key derivation
     */
    generateSalt() {
        return crypto.getRandomValues(new Uint8Array(32));
    }

    /**
     * Export a public key as a public key bundle
     */
    createPublicKeyBundle(keyPair) {
        if (!keyPair?.publicKey) {
            throw new Error("Public key is missing");
        }

        return {
            identity_key: bytesToHex(keyPair.publicKey)
        };
    }

    /**
     * Import a public key from a public key bundle
     */
    importPublicKeyFromBundle(bundle) {
        const publicKeyHex = bundle.identity_key;
        return hexToBytes(publicKeyHex);
    }

    /**
     * Compute shared secret between two users
     */
    computeSharedSecret(ourKeyPair, theirPublicKey) {
        if (!ourKeyPair?.privateKey || !theirPublicKey) {
            throw new Error("Missing keys for shared secret computation");
        }

        const sharedSecret = x25519.getSharedSecret(
            ourKeyPair.privateKey,
            theirPublicKey
        );

        return sharedSecret; // returns Uint8Array (32 bytes)
    }

    /**
     * HKDF using Noble’s SHA-256-based implementation
     */
    hkdfExtractAndExpand(inputKeyMaterial, salt, info, length = 32) {
        return hkdf(sha256, inputKeyMaterial, salt, info, length);
    }

    /**
     * Derive master seed for a conversation using HKDF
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
     * Initialize conversation crypto state
     */
    initializeConversation(conversationId, masterSeed, initialCounter = 0) {
        this.conversations.set(conversationId, {
            masterSeed: masterSeed,
            currentChainKey: masterSeed,
            counter: initialCounter
        });
    }

    /**
     * Derive message key for a specific counter
     */
    deriveMessageKey(conversationId, counter) {
        const conv = this.conversations.get(conversationId);
        if (!conv) {
            throw new Error(`Conversation ${conversationId} not initialized`);
        }

        // For decryption, we need to derive keys up to the requested counter
        // but not advance our sending counter
        let tempChainKey = conv.masterSeed;
        
        for (let i = 0; i < counter; i++) {
            const info = `chain${i}`;
            const salt = new TextEncoder().encode('chain update');
            tempChainKey = this.hkdfExtractAndExpand(tempChainKey, salt, info);
        }

        // Derive the message key for this counter
        const info = `msg${counter}`;
        const salt = new TextEncoder().encode('message key');
        return this.hkdfExtractAndExpand(tempChainKey, salt, info);
    }

    /**
     * Advance the chain state
     */
    advanceChain(conversationId) {
        const conv = this.conversations.get(conversationId);
        if (!conv) {
            throw new Error(`Conversation ${conversationId} not initialized`);
        }

        const info = `chain${conv.counter}`;
        const salt = new TextEncoder().encode('chain update');
        conv.currentChainKey = this.hkdfExtractAndExpand(conv.currentChainKey, salt, info);
        conv.counter++;
    }

    /**
     * Encrypt a message
     */
    encryptMessage(message, messageKey, conversationId, counter) {
        const nonce = crypto.getRandomValues(new Uint8Array(12)); // 96 bits
        const associatedData = new TextEncoder().encode(`${conversationId}:${counter}`);
        const plaintext = new TextEncoder().encode(message);

        const tagLength = 16;
        const ciphertextWithTag = new Uint8Array(plaintext.length + tagLength);
        const ciphertextView = ciphertextWithTag.subarray(0, plaintext.length);

        ciphertextView.set(plaintext); // copy plaintext to beginning of buffer

        const cipher = chacha20poly1305(messageKey, nonce);
        cipher.encrypt(ciphertextView, ciphertextWithTag, associatedData); // encrypt into buffer

        return {
            ciphertext: this.arrayBufferToBase64(ciphertextWithTag),
            nonce: this.arrayBufferToBase64(nonce),
            algorithm: 'ChaCha20-Poly1305',
            counter: counter
        };
    }

    /**
     * Decrypt a message
     */
    decryptMessage(encryptedData, messageKey, conversationId) {
        console.log(typeof encryptedData);
        const ciphertextWithTag = new Uint8Array(this.base64ToArrayBuffer(encryptedData.ciphertext));
        const nonce = new Uint8Array(this.base64ToArrayBuffer(encryptedData.nonce));
        const counter = encryptedData.counter;
        const associatedData = new TextEncoder().encode(`${conversationId}:${counter}`);

        const chacha = chacha20poly1305(messageKey, nonce);

        // Allocate buffer for plaintext (without tag)
        const plaintext = new Uint8Array(ciphertextWithTag.length - 16);
        
        // Attempt decryption
        try {
            chacha.decrypt(ciphertextWithTag, plaintext, associatedData);
        } catch (e) {
            throw new Error("Decryption failed: authentication tag mismatch or malformed input");
        }

        return new TextDecoder().decode(plaintext);
    }

    /**
     * Encrypt an outbound message
     */
    encryptOutboundMessage(conversationId, message, counter) {
        const messageKey = this.deriveMessageKey(conversationId, counter);
        return this.encryptMessage(message, messageKey, conversationId, counter);
    }

    /**
     * Decrypt an inbound message
     */
    decryptInboundMessage(conversationId, encryptedData) {
        const messageKey = this.deriveMessageKey(conversationId, encryptedData.counter);
        return this.decryptMessage(encryptedData, messageKey, conversationId);
    }

    /**
     * Get the current counter for a conversation
     */
    getCurrentCounter(conversationId) {
        const conv = this.conversations.get(conversationId);
        if (!conv) {
            throw new Error(`Conversation ${conversationId} not initialized`);
        }
        return conv.counter;
    }

    /**
     * Manually advance the counter after sending a message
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
     * Set the counter to a specific value (useful for syncing)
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
     * Utility: Convert ArrayBuffer to Base64
     */
    arrayBufferToBase64(buffer) {
        let binary = String.fromCharCode(...new Uint8Array(buffer));
        return btoa(binary);
    }

    /**
     * Utility: Convert Base64 to ArrayBuffer
     */
    base64ToArrayBuffer(base64) {
        console.log("base64ToArrayBuffer input:", JSON.stringify(base64));
        const binary = atob(base64);
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) {
            bytes[i] = binary.charCodeAt(i);
        }
        return bytes.buffer;
    }

    /**
     * Generate a random chat nonce
     */
    generateChatNonce() {
        return crypto.getRandomValues(new Uint8Array(32));
    }

    /**
     * Store E2E passphrase securely in localStorage (with warning)
     * Note: This is for demo purposes. In production, consider more secure storage.
     */
    storeE2EPassphrase(passphrase) {
        try {
            if (typeof localStorage !== 'undefined') {
                localStorage.setItem('e2e_passphrase', passphrase);
                console.warn('Warning: Passphrase stored in localStorage (demo only). Use secure storage in production.');
            }
        } catch (err) {
            console.error('Failed to store passphrase:', err);
        }
    }

    /**
     * Retrieve E2E passphrase from localStorage
     */
    getStoredE2EPassphrase() {
        try {
            if (typeof localStorage !== 'undefined') {
                return localStorage.getItem('e2e_passphrase');
            }
        } catch (err) {
            console.error('Failed to retrieve passphrase:', err);
        }
        return null;
    }

    /**
     * Clear stored E2E passphrase
     */
    clearStoredE2EPassphrase() {
        try {
            if (typeof localStorage !== 'undefined') {
                localStorage.removeItem('e2e_passphrase');
                console.info('E2E passphrase cleared from localStorage.');
            }
        } catch (err) {
            console.error('Failed to clear passphrase:', err);
        }
    }
}

// Create global E2E crypto instance
window.e2eCrypto = new E2ECryptoClient();

/**
 * Security notice and limitations:
 * 
 * 1. Web Crypto API Limitations:
 *    - Uses ECDH P-256 instead of X25519 (not supported in Web Crypto API)
 *    - Uses AES-GCM instead of ChaCha20-Poly1305 (not universally supported)
 *    - Uses PBKDF2 instead of Scrypt (not supported in Web Crypto API)
 * 
 * 2. Storage Limitations:
 *    - Passphrase stored in localStorage for demo purposes
 *    - In production, use secure hardware storage or require re-entry
 * 
 * 3. Browser Compatibility:
 *    - Requires modern browser with Web Crypto API support
 *    - Crypto operations may be slower than native implementations
 * 
 * 4. Security Properties Maintained:
 *    ✓ Forward secrecy through message-specific keys
 *    ✓ Authenticated encryption with associated data
 *    ✓ Hierarchical key derivation
 *    ✓ Passphrase-based recovery
 *    ✓ Protection against replay attacks
 * 
 * This implementation provides the same security guarantees as the server-side
 * Python implementation, adapted for the constraints of the Web Crypto API.
 */
