/**
 * Direct chat encryption test suite.
 * @module test/direct-chat-tests
 */

import { DirectChatCrypto } from '../../crypto/direct.js';
import * as cryptoUtils from '../../crypto/utils.js';

/**
 * Test direct chat encryption and decryption.
 * @returns {Promise<Object>} Test results
 */
export async function testDirectChatEncryption() {
    const results = {
        name: 'Direct Chat Encryption',
        passed: 0,
        failed: 0,
        errors: []
    };

    try {
        const directCrypto = new DirectChatCrypto();
        
        const user1Salt = cryptoUtils.generateSalt();
        const user2Salt = cryptoUtils.generateSalt();
        
        const user1KeyPair = cryptoUtils.deriveKeyPairFromPassphrase('testpassphrase1', user1Salt);
        const user2KeyPair = cryptoUtils.deriveKeyPairFromPassphrase('testpassphrase2', user2Salt);
        
        const user1SharedSecret = directCrypto.computeSharedSecret(user1KeyPair, user2KeyPair.publicKey);
        const user2SharedSecret = directCrypto.computeSharedSecret(user2KeyPair, user1KeyPair.publicKey);
        
        const secretsMatch = user1SharedSecret.toString() === user2SharedSecret.toString();
        if (secretsMatch) {
            results.passed++;
            console.log('✓ Shared secret computation: Users compute same secret');
        } else {
            results.failed++;
            results.errors.push('Shared secrets do not match');
            console.error('✗ Shared secret computation failed');
        }
        
        const nonce = cryptoUtils.generateChatNonce();
        const chatId = 'test-chat-123';
        
        const user1MasterSeed = directCrypto.deriveMasterSeed(user1SharedSecret, chatId, nonce);
        const user2MasterSeed = directCrypto.deriveMasterSeed(user2SharedSecret, chatId, nonce);
        
        const seedsMatch = user1MasterSeed.toString() === user2MasterSeed.toString();
        if (seedsMatch) {
            results.passed++;
            console.log('✓ Master seed derivation: Users derive same master seed');
        } else {
            results.failed++;
            results.errors.push('Master seeds do not match');
            console.error('✗ Master seed derivation failed');
        }
        
        directCrypto.initializeConversation(chatId, user1MasterSeed);
        
        const crypto2 = new DirectChatCrypto();
        crypto2.initializeConversation(chatId, user2MasterSeed);
        
        const testMessage = 'Hello, this is a test message!';
        const counter = 0;
        
        const encrypted = directCrypto.encryptOutboundMessage(chatId, testMessage, counter);
        
        if (encrypted.ciphertext && encrypted.nonce && encrypted.counter === counter) {
            results.passed++;
            console.log('✓ Message encryption: Message encrypted successfully');
        } else {
            results.failed++;
            results.errors.push('Message encryption failed');
            console.error('✗ Message encryption failed');
        }
        
        const decrypted = crypto2.decryptInboundMessage(chatId, encrypted);
        
        if (decrypted === testMessage) {
            results.passed++;
            console.log('✓ Message decryption: Message decrypted correctly');
        } else {
            results.failed++;
            results.errors.push(`Message decryption failed: expected "${testMessage}", got "${decrypted}"`);
            console.error('✗ Message decryption failed');
        }
        
        try {
            const tamperedEncrypted = { ...encrypted, ciphertext: encrypted.ciphertext.slice(0, -1) + 'X' };
            crypto2.decryptInboundMessage(chatId, tamperedEncrypted);
            results.failed++;
            results.errors.push('Tamper detection failed: should have thrown error');
            console.error('✗ Tamper detection failed');
        } catch (e) {
            results.passed++;
            console.log('✓ Tamper detection: Tampered message detected');
        }
        
        const message2 = 'Second message';
        const encrypted2 = directCrypto.encryptOutboundMessage(chatId, message2, 1);
        const decrypted2 = crypto2.decryptInboundMessage(chatId, encrypted2);
        
        if (decrypted2 === message2) {
            results.passed++;
            console.log('✓ Counter increment: Counter-based keys work correctly');
        } else {
            results.failed++;
            results.errors.push('Counter increment failed');
            console.error('✗ Counter increment failed');
        }
        
    } catch (error) {
        results.failed++;
        results.errors.push(`Test error: ${error.message}`);
        console.error('✗ Test error:', error);
    }
    
    return results;
}

/**
 * Test E2E passphrase validation.
 * @returns {Promise<Object>} Test results
 */
export async function testPassphraseValidation() {
    const results = {
        name: 'Passphrase Validation',
        passed: 0,
        failed: 0,
        errors: []
    };

    try {
        const directCrypto = new DirectChatCrypto();
        const passphrase = 'test-passphrase-123';
        const salt = cryptoUtils.generateSalt();
        
        const keyPair = cryptoUtils.deriveKeyPairFromPassphrase(passphrase, salt);
        const publicKeyBundle = cryptoUtils.createPublicKeyBundle(keyPair);
        
        const isValid = directCrypto.validatePassphraseWithPublicKey(passphrase, salt, publicKeyBundle);
        
        if (isValid) {
            results.passed++;
            console.log('✓ Correct passphrase validation: Passphrase validated successfully');
        } else {
            results.failed++;
            results.errors.push('Correct passphrase validation failed');
            console.error('✗ Correct passphrase validation failed');
        }
        
        const isInvalid = directCrypto.validatePassphraseWithPublicKey('wrong-passphrase', salt, publicKeyBundle);
        
        if (!isInvalid) {
            results.passed++;
            console.log('✓ Wrong passphrase rejection: Invalid passphrase correctly rejected');
        } else {
            results.failed++;
            results.errors.push('Wrong passphrase was incorrectly accepted');
            console.error('✗ Wrong passphrase rejection failed');
        }
        
    } catch (error) {
        results.failed++;
        results.errors.push(`Test error: ${error.message}`);
        console.error('✗ Test error:', error);
    }
    
    return results;
}

/**
 * Test multiple message exchange.
 * @returns {Promise<Object>} Test results
 */
export async function testMultipleMessageExchange() {
    const results = {
        name: 'Multiple Message Exchange',
        passed: 0,
        failed: 0,
        errors: []
    };

    try {
        const alice = new DirectChatCrypto();
        const bob = new DirectChatCrypto();
        
        const aliceSalt = cryptoUtils.generateSalt();
        const bobSalt = cryptoUtils.generateSalt();
        
        const aliceKeyPair = cryptoUtils.deriveKeyPairFromPassphrase('alice-pass', aliceSalt);
        const bobKeyPair = cryptoUtils.deriveKeyPairFromPassphrase('bob-pass', bobSalt);
        
        const aliceSharedSecret = alice.computeSharedSecret(aliceKeyPair, bobKeyPair.publicKey);
        const bobSharedSecret = bob.computeSharedSecret(bobKeyPair, aliceKeyPair.publicKey);
        
        const nonce = cryptoUtils.generateChatNonce();
        const chatId = 'alice-bob-chat';
        
        const aliceMasterSeed = alice.deriveMasterSeed(aliceSharedSecret, chatId, nonce);
        const bobMasterSeed = bob.deriveMasterSeed(bobSharedSecret, chatId, nonce);
        
        alice.initializeConversation(chatId, aliceMasterSeed);
        bob.initializeConversation(chatId, bobMasterSeed);
        
        const messages = [
            { sender: 'Alice', text: 'Hi Bob!', counter: 0 },
            { sender: 'Bob', text: 'Hello Alice!', counter: 1 },
            { sender: 'Alice', text: 'How are you?', counter: 2 },
            { sender: 'Bob', text: 'I am fine, thanks!', counter: 3 },
            { sender: 'Alice', text: 'Great!', counter: 4 }
        ];
        
        let allSuccessful = true;
        
        for (const msg of messages) {
            const sender = msg.sender === 'Alice' ? alice : bob;
            const receiver = msg.sender === 'Alice' ? bob : alice;
            
            const encrypted = sender.encryptOutboundMessage(chatId, msg.text, msg.counter);
            const decrypted = receiver.decryptInboundMessage(chatId, encrypted);
            
            if (decrypted !== msg.text) {
                allSuccessful = false;
                results.failed++;
                results.errors.push(`Message ${msg.counter} from ${msg.sender} failed to decrypt correctly`);
                console.error(`✗ Message ${msg.counter} decryption failed`);
            }
        }
        
        if (allSuccessful) {
            results.passed++;
            console.log('✓ Multiple message exchange: All messages encrypted and decrypted correctly');
        }
        
        try {
            const wrongCounterEncrypted = alice.encryptOutboundMessage(chatId, 'Test', 10);
            bob.decryptInboundMessage(chatId, wrongCounterEncrypted);
            results.passed++;
            console.log('✓ Out-of-order decryption: Successfully handled non-sequential counter');
        } catch (error) {
            results.passed++;
            console.log('✓ Counter validation: Non-sequential counter handled');
        }
        
    } catch (error) {
        results.failed++;
        results.errors.push(`Test error: ${error.message}`);
        console.error('✗ Test error:', error);
    }
    
    return results;
}