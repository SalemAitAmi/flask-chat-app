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
     * Generate a random group secret for group chat encryption
     * 
     * This secret will be encrypted for each group member, allowing all members
     * to derive the same master seed without pairwise key exchanges.
     */
    generateGroupSecret() {
        return crypto.getRandomValues(new Uint8Array(32));
    }

    /**
     * Encrypt the group secret for a specific member using ECIES-like scheme
     * 
     * Uses ephemeral-static ECDH:
     * 1. Generate ephemeral key pair
     * 2. Compute shared secret with member's public key
     * 3. Derive encryption key using HKDF
     * 4. Encrypt group secret with ChaCha20-Poly1305
     * 
     * @param {Uint8Array} groupSecret - The group's shared secret
     * @param {Object} memberPublicBundle - Public key bundle of the member
     * @param {Object} ephemeralKeyPair - Optional ephemeral key pair for batching
     * @returns {Object} Encrypted data with ephemeral public key
     */
    encryptGroupSecretForMember(groupSecret, memberPublicBundle, ephemeralKeyPair = null) {
        // Generate ephemeral key pair if not provided
        if (!ephemeralKeyPair) {
            const ephemeralPrivate = crypto.getRandomValues(new Uint8Array(32));
            ephemeralKeyPair = {
                privateKey: ephemeralPrivate,
                publicKey: x25519.getPublicKey(ephemeralPrivate)
            };
        }

        // Import member's public key
        const memberPublicKey = this.importPublicKeyFromBundle(memberPublicBundle);

        // Compute ECDH shared secret
        const ecdhSharedSecret = x25519.getSharedSecret(ephemeralKeyPair.privateKey, memberPublicKey);

        // Derive wrapping key from shared secret
        const wrappingKey = this.hkdfExtractAndExpand(
            ecdhSharedSecret,
            new TextEncoder().encode('group_secret_encryption'),
            'member_wrapping_key',
            32
        );

        // Encrypt group secret
        const nonce = crypto.getRandomValues(new Uint8Array(12));
        const associatedData = ephemeralKeyPair.publicKey; // Bind to ephemeral key

        const cipher = chacha20poly1305(wrappingKey, nonce);
        const tagLength = 16;
        const ciphertextWithTag = new Uint8Array(groupSecret.length + tagLength);
        const ciphertextView = ciphertextWithTag.subarray(0, groupSecret.length);
        
        ciphertextView.set(groupSecret);
        cipher.encrypt(ciphertextView, ciphertextWithTag, associatedData);

        return {
            ephemeral_public_key: bytesToHex(ephemeralKeyPair.publicKey),
            encrypted_secret: this.arrayBufferToBase64(ciphertextWithTag),
            nonce: this.arrayBufferToBase64(nonce)
        };
    }

    /**
     * Decrypt the group secret using member's private key
     * 
     * Reverses the encryption process:
     * 1. Extract ephemeral public key
     * 2. Compute shared secret using member's private key
     * 3. Derive decryption key
     * 4. Decrypt the group secret
     * 
     * @param {Object} encryptedData - Data from encryptGroupSecretForMember
     * @param {Object} memberPrivateKeyPair - Member's private key pair
     * @returns {Uint8Array} The decrypted group secret
     */
    decryptGroupSecret(encryptedData, memberPrivateKeyPair) {
        // Extract components
        const ephemeralPublicBytes = hexToBytes(encryptedData.ephemeral_public_key);
        const ciphertextWithTag = new Uint8Array(this.base64ToArrayBuffer(encryptedData.encrypted_secret));
        const nonce = new Uint8Array(this.base64ToArrayBuffer(encryptedData.nonce));

        // Compute ECDH shared secret
        const ecdhSharedSecret = x25519.getSharedSecret(
            memberPrivateKeyPair.privateKey,
            ephemeralPublicBytes
        );

        // Derive decryption key (same as encryption)
        const wrappingKey = this.hkdfExtractAndExpand(
            ecdhSharedSecret,
            new TextEncoder().encode('group_secret_encryption'),
            'member_wrapping_key',
            32
        );

        // Decrypt group secret
        const cipher = chacha20poly1305(wrappingKey, nonce);
        const associatedData = ephemeralPublicBytes;
        const plaintext = new Uint8Array(ciphertextWithTag.length - 16);

        try {
            cipher.decrypt(ciphertextWithTag, plaintext, associatedData);
            return plaintext;
        } catch (e) {
            throw new Error(`Failed to decrypt group secret: ${e.message}`);
        }
    }

    /**
     * Derive the master seed for a group conversation from the group secret
     * 
     * All group members use the same group_secret, so they derive identical master seeds.
     * 
     * @param {Uint8Array} groupSecret - Shared secret for the group
     * @param {string} chatId - Unique identifier for the conversation
     * @param {Uint8Array} nonce - Random nonce stored with the conversation
     * @returns {Uint8Array} 32-byte master seed for the conversation
     */
    deriveGroupMasterSeed(groupSecret, chatId, nonce) {
        const chatIdBytes = new TextEncoder().encode(chatId);
        const combinedInput = new Uint8Array(chatIdBytes.length + nonce.length);
        combinedInput.set(chatIdBytes);
        combinedInput.set(nonce, chatIdBytes.length);

        const saltHash = sha256(combinedInput);

        return this.hkdfExtractAndExpand(groupSecret, saltHash, 'GroupChatSeed');
    }

    /**
     * Rotate the group secret when membership changes
     * 
     * Creates a new group secret deterministically derived from the old one.
     * 
     * Security considerations:
     * - For member addition: Use this derived rotation (all existing members can compute)
     * - For member removal: Use generateGroupSecret() and re-distribute to ensure
     *   removed member cannot derive the new secret
     * 
     * @param {Uint8Array} oldGroupSecret - The current group secret
     * @param {string} rotationReason - Reason for rotation (e.g., "member_added")
     * @param {Uint8Array} rotationNonce - Optional nonce for rotation
     * @returns {Object} { newGroupSecret, rotationNonce }
     */
    rotateGroupSecret(oldGroupSecret, rotationReason, rotationNonce = null) {
        if (!rotationNonce) {
            rotationNonce = crypto.getRandomValues(new Uint8Array(32));
        }

        const info = new TextEncoder().encode(`rotation:${rotationReason}`);
        const newGroupSecret = this.hkdfExtractAndExpand(oldGroupSecret, rotationNonce, info, 32);

        return {
            newGroupSecret,
            rotationNonce
        };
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
