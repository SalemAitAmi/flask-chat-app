/**
 * Test suite runner.
 * @module test/test-runner
 */

import { testUserRegistration, testUserLogin, testE2EKeyRetrieval } from './user-tests.js';
import { testDirectChatEncryption, testPassphraseValidation, testMultipleMessageExchange } from './direct-chat-tests.js';
import { displayTestResults } from '../core/modals.js';

/**
 * Run all tests and display results.
 */
export async function runAllTests() {
    console.log('=== Starting Test Suite ===\n');
    
    const testSuites = [
        testUserRegistration,
        testUserLogin,
        testE2EKeyRetrieval,
        testDirectChatEncryption,
        testPassphraseValidation,
        testMultipleMessageExchange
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