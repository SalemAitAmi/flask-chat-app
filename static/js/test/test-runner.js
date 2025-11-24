/**
 * Test suite runner.
 * @module test/test-runner
 */

import { testUserRegistration, testUserLogin, testE2EKeyRetrieval } from './user-tests.js';
import { testDirectChatEncryption, testPassphraseValidation, testMultipleMessageExchange } from './direct-chat-tests.js';
import { testPreKeyGeneration, testSignedPreKeyVerification, testPreKeyStorage, testPublicKeyBundleWithPreKeys } from './prekey-tests.js';
import { runAllPerformanceProfiles, displayPerformanceResults } from './performance-tests.js';
import { displayTestResults } from '../core/modals.js';

/**
 * Run all correctness tests and display results.
 */
export async function runAllTests() {
    console.log('=== Starting Test Suite ===\n');
    
    const testSuites = [
        testUserRegistration,
        testUserLogin,
        testE2EKeyRetrieval,
        testDirectChatEncryption,
        testPassphraseValidation,
        testMultipleMessageExchange,
        testPreKeyGeneration,
        testSignedPreKeyVerification,
        testPreKeyStorage,
        testPublicKeyBundleWithPreKeys
    ];
    
    const allResults = [];
    
    for (const testSuite of testSuites) {
        console.log(`Running ${testSuite.name}...`);
        const result = await testSuite();
        allResults.push(result);
        console.log(`${result.name}: ${result.passed} passed, ${result.failed} failed\n`);
    }
    
    displayTestResults(allResults);
}

/**
 * Run performance profiling tests and display results.
 */
export async function runPerformanceTests() {
    console.log('=== Starting Performance Tests ===\n');
    
    const results = await runAllPerformanceProfiles();
    
    // Log summary to console
    console.log('\nPerformance Summary:');
    for (const r of results) {
        console.log(`  ${r.name}: avg=${r.avgMs}ms, min=${r.minMs}ms, max=${r.maxMs}ms`);
    }
    
    displayPerformanceResults(results);
}