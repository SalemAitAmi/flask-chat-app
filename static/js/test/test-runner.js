/**
 * Test suite runner.
 * @module test/test-runner
 */

import { testUserRegistration, testUserLogin, testE2EKeyRetrieval } from './user-tests.js';
import { testDirectChatEncryption, testPassphraseValidation, testMultipleMessageExchange } from './direct-chat-tests.js';
import { testPreKeyGeneration, testSignedPreKeyVerification, testPreKeyStorage, testPublicKeyBundleWithPreKeys } from './prekey-tests.js';
import { 
    testTreeConstruction, 
    testDHKeyComputation, 
    testProxyBranches, 
    testMemberOperations,
    testGroupMessageEncryption,
    testTreeSerialization,
    testGroupChatCryptoIntegration,
    testVersionSynchronization,
    testSignedPreKeySignature
} from './tbgdh-tests.js';
import { runAllPerformanceProfiles, displayPerformanceResults } from './performance-tests.js';
import { displayTestResults } from '../core/modals.js';

/**
 * Run all correctness tests and display results.
 */
export async function runAllTests() {
    console.log('=== Starting Test Suite ===\n');
    
    const testSuites = [
        // User tests
        testUserRegistration,
        testUserLogin,
        testE2EKeyRetrieval,
        
        // Direct chat tests
        testDirectChatEncryption,
        testPassphraseValidation,
        testMultipleMessageExchange,
        
        // Pre-key tests
        testPreKeyGeneration,
        testSignedPreKeyVerification,
        testPreKeyStorage,
        testPublicKeyBundleWithPreKeys,
        
        // TBGDH group chat tests
        testTreeConstruction,
        testDHKeyComputation,
        testProxyBranches,
        testMemberOperations,
        testGroupMessageEncryption,
        testTreeSerialization,
        testGroupChatCryptoIntegration,
        testVersionSynchronization,
        testSignedPreKeySignature
    ];
    
    const allResults = [];
    
    for (const testSuite of testSuites) {
        console.log(`Running ${testSuite.name}...`);
        try {
            const result = await testSuite();
            allResults.push(result);
            console.log(`${result.name}: ${result.passed} passed, ${result.failed} failed\n`);
        } catch (error) {
            allResults.push({
                name: testSuite.name || 'Unknown Test',
                passed: 0,
                failed: 1,
                errors: [`Test suite error: ${error.message}`]
            });
            console.error(`${testSuite.name} failed with error:`, error);
        }
    }
    
    displayTestResults(allResults);
}

/**
 * Run only TBGDH tests.
 */
export async function runTBGDHTests() {
    console.log('=== Starting TBGDH Test Suite ===\n');
    
    const testSuites = [
        testTreeConstruction,
        testDHKeyComputation,
        testSignedPreKeySignature,  // Added signature test early to validate helper
        testProxyBranches,
        testMemberOperations,
        testGroupMessageEncryption,
        testTreeSerialization,
        testGroupChatCryptoIntegration,
        testVersionSynchronization
    ];
    
    const allResults = [];
    
    for (const testSuite of testSuites) {
        console.log(`Running ${testSuite.name}...`);
        try {
            const result = await testSuite();
            allResults.push(result);
            console.log(`${result.name}: ${result.passed} passed, ${result.failed} failed\n`);
        } catch (error) {
            allResults.push({
                name: testSuite.name || 'Unknown Test',
                passed: 0,
                failed: 1,
                errors: [`Test suite error: ${error.message}`]
            });
            console.error(`${testSuite.name} failed with error:`, error);
        }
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