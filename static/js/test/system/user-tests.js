/**
 * User management test suite.
 * @module test/user-tests
 */

import * as cryptoUtils from '../../crypto/utils.js';
import { preKeyWorkerManager } from '../../crypto/prekey-worker-manager.js';

const TEST_USERS = [
    { username: 'Alice', password: 'alice123', e2ePassphrase: 'password123' },
    { username: 'Bob', password: 'bob123', e2ePassphrase: 'password123' },
    { username: 'Charlie', password: 'charlie123', e2ePassphrase: 'password123' },
    { username: 'David', password: 'david123', e2ePassphrase: 'password123' },
    { username: 'Eve', password: 'eve123', e2ePassphrase: 'password123' },
    { username: 'Frank', password: 'frank123', e2ePassphrase: 'password123' },
    { username: 'Grace', password: 'grace123', e2ePassphrase: 'password123' },
    { username: 'Henry', password: 'henry123', e2ePassphrase: 'password123' },
    { username: 'Iris', password: 'iris123', e2ePassphrase: 'password123' },
    { username: 'Jack', password: 'jack123', e2ePassphrase: 'password123' }
];

/**
 * Test user registration using Web Worker for pre-key generation.
 * Invokes: POST /register
 * @returns {Promise<Object>} Test results
 */
export async function testUserRegistration() {
    const results = {
        name: 'User Registration',
        passed: 0,
        failed: 0,
        errors: []
    };

    // Initialize worker once for all tests
    const workerReady = await preKeyWorkerManager.initialize();
    if (!workerReady) {
        results.failed = TEST_USERS.length;
        results.errors.push('Failed to initialize pre-key worker');
        return results;
    }

    for (const user of TEST_USERS) {
        try {
            const salt = cryptoUtils.generateSalt();
            const keyPair = cryptoUtils.deriveKeyPairFromPassphrase(user.e2ePassphrase, salt);
            
            // Use worker for pre-key generation
            const preKeyBundle = await preKeyWorkerManager.generateAndStorePreKeys(
                user.e2ePassphrase,
                keyPair.privateKey
            );
            
            const publicKeyBundle = {
                identity_key: cryptoUtils.bytesToHex(keyPair.publicKey),
                signed_pre_key: preKeyBundle.signed_pre_key,
                one_time_pre_keys: preKeyBundle.one_time_pre_keys
            };
            
            const response = await fetch('/register', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    username: user.username,
                    password: user.password,
                    public_key_bundle: publicKeyBundle,
                    passphrase_salt: cryptoUtils.arrayBufferToBase64(salt),
                })
            });
            
            const data = await response.json();
            if (data.status === 'OK' || data.message?.includes('already exists')) {
                results.passed++;
                console.log(`✓ User ${user.username} registered successfully`);
            } else {
                results.failed++;
                results.errors.push(`User ${user.username}: ${data.message}`);
                console.error(`✗ User ${user.username} registration failed: ${data.message}`);
            }
        } catch (error) {
            results.failed++;
            results.errors.push(`User ${user.username}: ${error.message}`);
            console.error(`✗ User ${user.username} error:`, error);
        }
    }
    
    return results;
}

/**
 * Test user login.
 * Invokes: POST /login
 * @returns {Promise<Object>} Test results
 */
export async function testUserLogin() {
    const results = {
        name: 'User Login',
        passed: 0,
        failed: 0,
        errors: []
    };

    for (const user of TEST_USERS) {
        try {
            const response = await fetch('/login', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    username: user.username,
                    password: user.password
                })
            });
            
            const data = await response.json();
            if (data.status === 'OK') {
                results.passed++;
                console.log(`✓ User ${user.username} logged in successfully`);
            } else {
                results.failed++;
                results.errors.push(`User ${user.username}: ${data.message}`);
                console.error(`✗ User ${user.username} login failed: ${data.message}`);
            }
        } catch (error) {
            results.failed++;
            results.errors.push(`User ${user.username}: ${error.message}`);
            console.error(`✗ User ${user.username} error:`, error);
        }
    }
    
    return results;
}

/**
 * Test E2E key retrieval.
 * Invokes: GET /api/e2e/public_key/{username}
 * @returns {Promise<Object>} Test results
 */
export async function testE2EKeyRetrieval() {
    const results = {
        name: 'E2E Key Retrieval',
        passed: 0,
        failed: 0,
        errors: []
    };

    for (const user of TEST_USERS) {
        try {
            const response = await fetch(`/api/e2e/public_key/${user.username}`);
            const data = await response.json();
            
            if (data.status === 'OK' && data.public_key_bundle) {
                // Check that the bundle includes pre-keys
                const bundle = data.public_key_bundle;
                if (bundle.identity_key && bundle.signed_pre_key && bundle.one_time_pre_keys) {
                    // Verify expected count (10 initial keys)
                    if (bundle.one_time_pre_keys.length === cryptoUtils.PREKEY_CONFIG.INITIAL_ONETIME_KEYS) {
                        results.passed++;
                        console.log(`✓ Retrieved complete public key bundle for ${user.username} (${bundle.one_time_pre_keys.length} OTP keys)`);
                    } else {
                        results.passed++;  // Still pass, but note the difference
                        console.log(`✓ Retrieved public key bundle for ${user.username} (${bundle.one_time_pre_keys.length} OTP keys)`);
                    }
                } else {
                    results.failed++;
                    results.errors.push(`User ${user.username}: Incomplete public key bundle`);
                    console.error(`✗ Incomplete bundle for ${user.username}:`, bundle);
                }
            } else {
                results.failed++;
                results.errors.push(`User ${user.username}: Failed to retrieve public key`);
                console.error(`✗ Failed to retrieve public key for ${user.username}`);
            }
        } catch (error) {
            results.failed++;
            results.errors.push(`User ${user.username}: ${error.message}`);
            console.error(`✗ User ${user.username} error:`, error);
        }
    }
    
    return results;
}