/**
 * Performance profiling tests for crypto functions.
 * Isolated from correctness tests to measure execution time independently.
 * @module test/performance-tests
 */

import * as cryptoUtils from '../../crypto/utils.js';
import * as ed25519 from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha512';

// Ensure ed25519 sync is available
ed25519.etc.sha512Sync = (...m) => sha512(ed25519.etc.concatBytes(...m));

/**
 * Profile a function by running it multiple times and computing average execution time.
 * @param {string} name - Name of the function being profiled
 * @param {Function} fn - Function to profile (can be async)
 * @param {number} iterations - Number of iterations to run
 * @returns {Promise<Object>} Profiling results
 */
async function profileFunction(name, fn, iterations = 10) {
    const times = [];
    
    // Warm-up run (not counted)
    try {
        await fn();
    } catch (e) {
        console.error(`[Profile] Warm-up failed for ${name}:`, e);
    }
    
    for (let i = 0; i < iterations; i++) {
        const start = performance.now();
        try {
            await fn();
        } catch (e) {
            console.error(`[Profile] Iteration ${i} failed for ${name}:`, e);
        }
        const end = performance.now();
        times.push(end - start);
    }
    
    const avg = times.reduce((a, b) => a + b, 0) / times.length;
    const min = Math.min(...times);
    const max = Math.max(...times);
    const stdDev = Math.sqrt(times.reduce((sum, t) => sum + Math.pow(t - avg, 2), 0) / times.length);
    
    return {
        name,
        iterations,
        avgMs: avg,  // Keep as number, not string
        minMs: min,  // Keep as number, not string
        maxMs: max,  // Keep as number, not string
        stdDevMs: stdDev,  // Keep as number, not string
        times
    };
}

/**
 * Profile deriveKeyPairFromPassphrase function.
 * @param {number} iterations - Number of iterations
 * @returns {Promise<Object>} Profiling results
 */
export async function profileDeriveKeyPair(iterations = 10) {
    // Local test data - no server fetches
    const passphrase = 'test-passphrase-for-profiling';
    const salt = cryptoUtils.generateSalt();
    
    return profileFunction(
        'deriveKeyPairFromPassphrase',
        () => cryptoUtils.deriveKeyPairFromPassphrase(passphrase, salt),
        iterations
    );
}

/**
 * Profile generatePreKeyPair function.
 * @param {number} iterations - Number of iterations
 * @returns {Promise<Object>} Profiling results
 */
export async function profileGeneratePreKeyPair(iterations = 10) {
    const passphrase = 'test-passphrase-for-profiling';
    const domain = 'E2E_TEST_DOMAIN';
    let keyId = 1;
    
    return profileFunction(
        'generatePreKeyPair',
        () => cryptoUtils.generatePreKeyPair(passphrase, domain, keyId++),
        iterations
    );
}

/**
 * Profile generateSignedPreKey function.
 * @param {number} iterations - Number of iterations
 * @returns {Promise<Object>} Profiling results
 */
export async function profileGenerateSignedPreKey(iterations = 10) {
    const passphrase = 'test-passphrase-for-profiling';
    const signingPrivateKey = ed25519.utils.randomPrivateKey();
    let keyId = 1;
    
    return profileFunction(
        'generateSignedPreKey',
        () => cryptoUtils.generateSignedPreKey(passphrase, signingPrivateKey, keyId++),
        iterations
    );
}

/**
 * Profile generateOneTimePreKeys function with different batch sizes.
 * @param {number} batchSize - Number of keys per batch
 * @param {number} iterations - Number of iterations
 * @returns {Promise<Object>} Profiling results
 */
export async function profileGenerateOneTimePreKeys(batchSize = 10, iterations = 5) {
    const passphrase = 'test-passphrase-for-profiling';
    let startId = 1;
    
    return profileFunction(
        `generateOneTimePreKeys (batch=${batchSize})`,
        () => {
            const result = cryptoUtils.generateOneTimePreKeys(passphrase, startId, batchSize);
            startId += batchSize;
            return result;
        },
        iterations
    );
}

/**
 * Profile verifySignedPreKey function.
 * @param {number} iterations - Number of iterations
 * @returns {Promise<Object>} Profiling results
 */
export async function profileVerifySignedPreKey(iterations = 10) {
    const passphrase = 'test-passphrase-for-profiling';
    const signingPrivateKey = ed25519.utils.randomPrivateKey();
    const signingPublicKey = ed25519.getPublicKey(signingPrivateKey);
    
    // Pre-generate a signed key to verify
    const signedKey = cryptoUtils.generateSignedPreKey(passphrase, signingPrivateKey, 1);
    const signedKeyBundle = {
        key_id: signedKey.keyId,
        public_key: cryptoUtils.bytesToHex(signedKey.publicKey),
        signature: cryptoUtils.bytesToHex(signedKey.signature),
        timestamp: signedKey.timestamp
    };
    
    return profileFunction(
        'verifySignedPreKey',
        () => cryptoUtils.verifySignedPreKey(signedKeyBundle, signingPublicKey),
        iterations
    );
}

/**
 * Profile createPublicKeyBundle WITHOUT pre-keys.
 * @param {number} iterations - Number of iterations
 * @returns {Promise<Object>} Profiling results
 */
export async function profileCreatePublicKeyBundleWithoutPreKeys(iterations = 10) {
    const passphrase = 'test-passphrase-for-profiling';
    const salt = cryptoUtils.generateSalt();
    const keyPair = cryptoUtils.deriveKeyPairFromPassphrase(passphrase, salt);
    
    return profileFunction(
        'createPublicKeyBundle (no pre-keys)',
        () => cryptoUtils.createPublicKeyBundle(keyPair, null, false),
        iterations
    );
}

/**
 * Profile createPublicKeyBundle WITH pre-keys (the slow operation).
 * @param {number} iterations - Number of iterations
 * @returns {Promise<Object>} Profiling results
 */
export async function profileCreatePublicKeyBundleWithPreKeys(iterations = 3) {
    const passphrase = 'test-passphrase-for-profiling';
    const salt = cryptoUtils.generateSalt();
    const keyPair = cryptoUtils.deriveKeyPairFromPassphrase(passphrase, salt);
    
    // Clear stored keys before each run to avoid localStorage bloat
    cryptoUtils.clearStoredPreKeys();
    
    return profileFunction(
        'createPublicKeyBundle (with 100 pre-keys)',
        () => {
            cryptoUtils.clearStoredPreKeys();
            return cryptoUtils.createPublicKeyBundle(keyPair, passphrase, true);
        },
        iterations
    );
}

/**
 * Profile localStorage operations.
 * @param {number} iterations - Number of iterations
 * @returns {Promise<Object>} Profiling results
 */
export async function profileLocalStorageOperations(iterations = 50) {
    const passphrase = 'test-passphrase-for-profiling';
    const signingPrivateKey = ed25519.utils.randomPrivateKey();
    
    // Pre-generate keys
    const signedKey = cryptoUtils.generateSignedPreKey(passphrase, signingPrivateKey, 1);
    const oneTimeKeys = cryptoUtils.generateOneTimePreKeys(passphrase, 1, 10);
    
    return profileFunction(
        'storePreKeysLocally',
        () => {
            cryptoUtils.clearStoredPreKeys();
            cryptoUtils.storePreKeysLocally(signedKey, oneTimeKeys);
        },
        iterations
    );
}

/**
 * Run all performance profiles and return comprehensive results.
 * @returns {Promise<Array<Object>>} Array of all profiling results
 */
export async function runAllPerformanceProfiles() {
    console.log('=== Starting Performance Profiling ===\n');
    
    const results = [];
    
    // Profile individual functions
    console.log('Profiling deriveKeyPairFromPassphrase...');
    results.push(await profileDeriveKeyPair(10));
    
    console.log('Profiling generatePreKeyPair...');
    results.push(await profileGeneratePreKeyPair(10));
    
    console.log('Profiling generateSignedPreKey...');
    results.push(await profileGenerateSignedPreKey(10));
    
    console.log('Profiling generateOneTimePreKeys (batch=1)...');
    results.push(await profileGenerateOneTimePreKeys(1, 10));
    
    console.log('Profiling generateOneTimePreKeys (batch=10)...');
    results.push(await profileGenerateOneTimePreKeys(10, 5));
    
    // console.log('Profiling generateOneTimePreKeys (batch=100)...');
    // results.push(await profileGenerateOneTimePreKeys(100, 3));
    
    console.log('Profiling verifySignedPreKey...');
    results.push(await profileVerifySignedPreKey(20));
    
    console.log('Profiling createPublicKeyBundle (no pre-keys)...');
    results.push(await profileCreatePublicKeyBundleWithoutPreKeys(10));
    
    console.log('Profiling createPublicKeyBundle (with pre-keys)...');
    results.push(await profileCreatePublicKeyBundleWithPreKeys(3));
    
    console.log('Profiling localStorage operations...');
    results.push(await profileLocalStorageOperations(50));
    
    console.log('\n=== Performance Profiling Complete ===\n');
    
    return results;
}

/**
 * Display performance results in a modal.
 * @param {Array<Object>} results - Profiling results
 */
export function displayPerformanceResults(results) {
    const modal = document.createElement('div');
    modal.className = 'fixed inset-0 bg-black bg-opacity-75 flex items-center justify-center z-50';
    
    let tableRows = results.map(r => `
        <tr class="border-b border-gray-700">
            <td class="px-4 py-2 text-left">${r.name}</td>
            <td class="px-4 py-2 text-right">${r.iterations}</td>
            <td class="px-4 py-2 text-right font-mono ${parseFloat(r.avgMs) > 1000 ? 'text-red-400' : parseFloat(r.avgMs) > 100 ? 'text-yellow-400' : 'text-green-400'}">${r.avgMs} ms</td>
            <td class="px-4 py-2 text-right font-mono">${r.minMs} ms</td>
            <td class="px-4 py-2 text-right font-mono">${r.maxMs} ms</td>
            <td class="px-4 py-2 text-right font-mono">${r.stdDevMs} ms</td>
        </tr>
    `).join('');
    
    modal.innerHTML = `
        <div class="bg-gray-800 p-6 rounded-lg max-w-4xl w-full mx-4 max-h-[80vh] overflow-y-auto">
            <h2 class="text-2xl font-bold text-white mb-4">Performance Profiling Results</h2>
            
            <div class="overflow-x-auto">
                <table class="w-full text-sm text-gray-300">
                    <thead class="bg-gray-700">
                        <tr>
                            <th class="px-4 py-2 text-left">Function</th>
                            <th class="px-4 py-2 text-right">Iterations</th>
                            <th class="px-4 py-2 text-right">Avg Time</th>
                            <th class="px-4 py-2 text-right">Min</th>
                            <th class="px-4 py-2 text-right">Max</th>
                            <th class="px-4 py-2 text-right">Std Dev</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${tableRows}
                    </tbody>
                </table>
            </div>
            
            <div class="mt-4 p-3 bg-gray-700 rounded text-sm text-gray-300">
                <p><span class="text-green-400">■</span> &lt; 100ms | 
                   <span class="text-yellow-400">■</span> 100-1000ms | 
                   <span class="text-red-400">■</span> &gt; 1000ms</p>
            </div>
            
            <div class="mt-6">
                <button id="close-perf-results" class="w-full bg-blue-500 hover:bg-blue-600 text-white font-medium py-2 px-4 rounded">
                    Close
                </button>
            </div>
        </div>
    `;
    
    document.body.appendChild(modal);
    
    document.getElementById('close-perf-results').addEventListener('click', () => {
        document.body.removeChild(modal);
    });
    
    modal.addEventListener('click', (e) => {
        if (e.target === modal) {
            document.body.removeChild(modal);
        }
    });
}