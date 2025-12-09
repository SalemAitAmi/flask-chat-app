/**
 * Pre-key functionality test suite.
 * @module test/prekey-tests
 */

import * as cryptoUtils from '../../crypto/utils.js';
import * as ed25519 from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha512';

// Ensure ed25519 sync is available
ed25519.etc.sha512Sync = (...m) => sha512(ed25519.etc.concatBytes(...m));

/**
 * Test pre-key generation.
 * @returns {Promise<Object>} Test results
 */
export async function testPreKeyGeneration() {
    const results = {
        name: 'Pre-Key Generation',
        passed: 0,
        failed: 0,
        errors: []
    };

    try {
        const passphrase = 'test-passphrase-12345';
        const salt = cryptoUtils.generateSalt();
        const keyPair = cryptoUtils.deriveKeyPairFromPassphrase(passphrase, salt);
        
        // Test signed pre-key generation (now using cryptoUtils directly)
        const signedKey = cryptoUtils.generateSignedPreKey(passphrase, keyPair.privateKey, 1);
        
        if (signedKey.keyId === 1 && signedKey.publicKey && signedKey.privateKey && signedKey.signature) {
            results.passed++;
            console.log('✓ Signed pre-key generation: Key generated with all required fields');
        } else {
            results.failed++;
            results.errors.push('Signed pre-key missing required fields');
        }
        
        // Test one-time pre-key generation
        const oneTimeKeys = cryptoUtils.generateOneTimePreKeys(passphrase, 1, 10);
        
        if (oneTimeKeys.length === 10) {
            results.passed++;
            console.log('✓ One-time pre-key generation: Generated correct number of keys');
        } else {
            results.failed++;
            results.errors.push(`Generated ${oneTimeKeys.length} keys instead of 10`);
        }
        
        // Verify all keys are unique
        const publicKeys = new Set(oneTimeKeys.map(k => cryptoUtils.bytesToHex(k.publicKey)));
        if (publicKeys.size === oneTimeKeys.length) {
            results.passed++;
            console.log('✓ Key uniqueness: All generated keys are unique');
        } else {
            results.failed++;
            results.errors.push('Duplicate keys generated');
        }
        
        // Test non-deterministic generation (same inputs should produce different keys)
        const signedKey2 = cryptoUtils.generateSignedPreKey(passphrase, keyPair.privateKey, 1);
        
        if (cryptoUtils.bytesToHex(signedKey.publicKey) !== cryptoUtils.bytesToHex(signedKey2.publicKey)) {
            results.passed++;
            console.log('✓ Non-deterministic generation: Same inputs produce different keys');
        } else {
            results.failed++;
            results.errors.push('Keys are deterministically derived (security issue)');
        }
        
    } catch (error) {
        results.failed++;
        results.errors.push(`Test error: ${error.message}`);
        console.error('✗ Test error:', error);
    }
    
    return results;
}

export async function testSignedPreKeyVerification() {
    const results = {
        name: 'Signed Pre-Key Verification',
        passed: 0,
        failed: 0,
        errors: []
    };

    try {
        const passphrase = 'test-passphrase-verify';
        
        // Generate Ed25519 key pair for signing
        const signingPrivateKey = ed25519.utils.randomPrivateKey();
        const signingPublicKey = ed25519.getPublicKey(signingPrivateKey);
        
        // Generate signed pre-key
        const signedKey = cryptoUtils.generateSignedPreKey(passphrase, signingPrivateKey, 1);
        
        // Create bundle format as would be received from server
        const signedKeyBundle = {
            key_id: signedKey.keyId,
            public_key: cryptoUtils.bytesToHex(signedKey.publicKey),
            signature: cryptoUtils.bytesToHex(signedKey.signature),
            timestamp: signedKey.timestamp
        };
        
        // Test valid signature verification
        const isValid = cryptoUtils.verifySignedPreKey(signedKeyBundle, signingPublicKey);
        
        if (isValid) {
            results.passed++;
            console.log('✓ Valid signature verification: Signature verified successfully');
        } else {
            results.failed++;
            results.errors.push('Failed to verify valid signature');
        }
        
        // Test tampered key detection
        const tamperedBundle = {
            ...signedKeyBundle,
            public_key: cryptoUtils.bytesToHex(cryptoUtils.generateSalt())
        };
        
        const isTampered = cryptoUtils.verifySignedPreKey(tamperedBundle, signingPublicKey);
        
        if (!isTampered) {
            results.passed++;
            console.log('✓ Tamper detection: Tampered key rejected');
        } else {
            results.failed++;
            results.errors.push('Failed to detect tampered key');
        }
        
        // Test wrong signer detection
        const wrongSignerPrivate = ed25519.utils.randomPrivateKey();
        const wrongSignerKey = ed25519.getPublicKey(wrongSignerPrivate);
        const isWrongSigner = cryptoUtils.verifySignedPreKey(signedKeyBundle, wrongSignerKey);
        
        if (!isWrongSigner) {
            results.passed++;
            console.log('✓ Wrong signer detection: Invalid signer rejected');
        } else {
            results.failed++;
            results.errors.push('Failed to detect wrong signer');
        }
        
    } catch (error) {
        results.failed++;
        results.errors.push(`Test error: ${error.message}`);
        console.error('✗ Test error:', error);
    }
    
    return results;
}

export async function testPreKeyStorage() {
    const results = {
        name: 'Pre-Key Local Storage',
        passed: 0,
        failed: 0,
        errors: []
    };

    try {
        const passphrase = 'test-storage-pass';
        const salt = cryptoUtils.generateSalt();
        const keyPair = cryptoUtils.deriveKeyPairFromPassphrase(passphrase, salt);
        
        // Clear any existing keys
        cryptoUtils.clearStoredPreKeys();
        
        // Generate and store keys
        const signedKey = cryptoUtils.generateSignedPreKey(passphrase, keyPair.privateKey, 42);
        const oneTimeKeys = cryptoUtils.generateOneTimePreKeys(passphrase, 100, 5);
        
        cryptoUtils.storePreKeysLocally(signedKey, oneTimeKeys);
        
        // Test retrieval of signed key
        const retrievedSigned = cryptoUtils.getStoredPrivateKey('signed', 42);
        
        if (retrievedSigned && cryptoUtils.bytesToHex(retrievedSigned) === cryptoUtils.bytesToHex(signedKey.privateKey)) {
            results.passed++;
            console.log('✓ Signed key storage: Key stored and retrieved correctly');
        } else {
            results.failed++;
            results.errors.push('Failed to retrieve signed key');
        }
        
        // Test retrieval of one-time key
        const retrievedOneTime = cryptoUtils.getStoredPrivateKey('oneTime', 102);
        
        if (retrievedOneTime && cryptoUtils.bytesToHex(retrievedOneTime) === cryptoUtils.bytesToHex(oneTimeKeys[2].privateKey)) {
            results.passed++;
            console.log('✓ One-time key storage: Key stored and retrieved correctly');
        } else {
            results.failed++;
            results.errors.push('Failed to retrieve one-time key');
        }
        
        // Test removal of used key
        cryptoUtils.removeUsedOneTimeKey(102);
        const removedKey = cryptoUtils.getStoredPrivateKey('oneTime', 102);
        
        if (!removedKey) {
            results.passed++;
            console.log('✓ Key removal: Used key removed successfully');
        } else {
            results.failed++;
            results.errors.push('Failed to remove used key');
        }
        
        // Clean up
        cryptoUtils.clearStoredPreKeys();
        
    } catch (error) {
        results.failed++;
        results.errors.push(`Test error: ${error.message}`);
        console.error('✗ Test error:', error);
    }
    
    return results;
}

export async function testPublicKeyBundleWithPreKeys() {
    const results = {
        name: 'Public Key Bundle with Pre-Keys',
        passed: 0,
        failed: 0,
        errors: []
    };

    try {
        const passphrase = 'test-bundle-pass';
        const salt = cryptoUtils.generateSalt();
        const keyPair = cryptoUtils.deriveKeyPairFromPassphrase(passphrase, salt);
        
        // Create bundle with pre-keys
        const bundle = cryptoUtils.createPublicKeyBundle(keyPair, passphrase, true);
        
        // Check identity key
        if (bundle.identity_key) {
            results.passed++;
            console.log('✓ Identity key present in bundle');
        } else {
            results.failed++;
            results.errors.push('Missing identity key');
        }
        
        // Check signed pre-key
        if (bundle.signed_pre_key && 
            bundle.signed_pre_key.key_id && 
            bundle.signed_pre_key.public_key && 
            bundle.signed_pre_key.signature && 
            bundle.signed_pre_key.timestamp) {
            results.passed++;
            console.log('✓ Signed pre-key present with all fields');
        } else {
            results.failed++;
            results.errors.push('Incomplete signed pre-key in bundle');
        }
        
        // Check one-time pre-keys - should match PREKEY_CONFIG.INITIAL_ONETIME_KEYS (10)
        if (bundle.one_time_pre_keys && bundle.one_time_pre_keys.length === 10) {
            results.passed++;
            console.log('✓ One-time pre-keys present (10 keys)');
        } else {
            results.failed++;
            results.errors.push(`Incorrect number of one-time pre-keys (expected 10, got ${bundle.one_time_pre_keys ? bundle.one_time_pre_keys.length : 'null'})`);
        }
        
        // Verify all one-time keys have required fields
        let allKeysValid = true;
        for (const key of bundle.one_time_pre_keys) {
            if (!key.key_id || !key.public_key) {
                allKeysValid = false;
                break;
            }
        }
        
        if (allKeysValid) {
            results.passed++;
            console.log('✓ All one-time pre-keys have required fields');
        } else {
            results.failed++;
            results.errors.push('Some one-time pre-keys missing fields');
        }
        
    } catch (error) {
        results.failed++;
        results.errors.push(`Test error: ${error.message}`);
        console.error('✗ Test error:', error);
    }
    
    return results;
}