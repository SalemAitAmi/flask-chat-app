/**
 * Refactored test suite runner with improved accuracy and command-line support.
 * @module test/refactored-test-runner
 */

import { testUserRegistration, testUserLogin, testE2EKeyRetrieval } from './system/user-tests.js';
import { testDirectChatEncryption, testPassphraseValidation, testMultipleMessageExchange } from './system/direct-chat-tests.js';
import { testPreKeyGeneration, testSignedPreKeyVerification, testPreKeyStorage, testPublicKeyBundleWithPreKeys } from './system/prekey-tests.js';
import { 
    testTreeConstruction, 
    testDHKeyComputation, 
    testProxyBranches, 
    testMemberOperations,
    testGroupMessageEncryption,
    testTreeSerialization,
    testGroupChatCryptoIntegration,
    testVersionSynchronization,
    testSignedPreKeySignature,
    testGroupCreationWithOfflineMembers,
    testGroupSecretConsistency,
    testProxyMemberMessageFlow,
    testLargeGroupWithProxies
} from './system/tbgdh-tests.js';
import { runAllPerformanceProfiles } from './system/performance-tests.js';

/**
 * Enhanced test result formatter
 */
class TestResultFormatter {
    static formatAsMarkdown(results, testType = 'Correctness') {
        const timestamp = new Date().toLocaleString();
        let totalPassed = 0;
        let totalFailed = 0;
        
        results.forEach(result => {
            totalPassed += result.passed || 0;
            totalFailed += result.failed || 0;
        });
        
        const totalTests = totalPassed + totalFailed;
        let status, emoji;
        
        if (totalFailed === 0) {
            status = "✅ ALL TESTS PASSED";
            emoji = "🎉";
        } else if (totalPassed > totalFailed) {
            status = "⚠️ PARTIAL FAILURE";
            emoji = "⚠️";
        } else {
            status = "❌ TOTAL FAILURE";
            emoji = "💥";
        }
        
        let markdown = `# ${testType} Test Results ${emoji}\n\n`;
        markdown += `**Status:** ${status}  \n`;
        markdown += `**Timestamp:** ${timestamp}  \n`;
        markdown += `**Total Tests:** ${totalTests} (${totalPassed} passed, ${totalFailed} failed)\n\n`;
        markdown += `---\n\n`;
        
        results.forEach(result => {
            const name = result.name || 'Unknown Test';
            const passed = result.passed || 0;
            const failed = result.failed || 0;
            const errors = result.errors || [];
            
            let suiteStatus;
            if (failed === 0) {
                suiteStatus = "✅";
            } else if (passed > failed) {
                suiteStatus = "⚠️";
            } else {
                suiteStatus = "❌";
            }
            
            markdown += `## ${suiteStatus} ${name}\n\n`;
            markdown += `**Passed:** ${passed}  \n`;
            markdown += `**Failed:** ${failed}\n\n`;
            
            if (errors.length > 0) {
                markdown += `### Errors:\n\n`;
                errors.forEach((error, i) => {
                    markdown += `${i + 1}. \`${error}\`\n`;
                });
                markdown += `\n`;
            }
            
            markdown += `---\n\n`;
        });
        
        return markdown;
    }
    
    static formatPerformanceAsMarkdown(results) {
        const timestamp = new Date().toLocaleString();
        
        let markdown = `# Performance Test Results 📊\n\n`;
        markdown += `**Timestamp:** ${timestamp}  \n`;
        markdown += `**Total Benchmarks:** ${results.length}\n\n`;
        markdown += `---\n\n`;
        
        results.forEach(result => {
            const name = result.name || 'Unknown Benchmark';
            const avgMs = result.avgMs || 0;
            const minMs = result.minMs || 0;
            const maxMs = result.maxMs || 0;
            const iterations = result.iterations || 0;
            
            let rating;
            if (avgMs < 10) {
                rating = "🚀 Excellent";
            } else if (avgMs < 50) {
                rating = "✅ Good";
            } else if (avgMs < 100) {
                rating = "⚠️ Acceptable";
            } else {
                rating = "❌ Slow";
            }
            
            markdown += `## ${rating} ${name}\n\n`;
            markdown += `**Average:** ${avgMs.toFixed(2)}ms  \n`;
            markdown += `**Minimum:** ${minMs.toFixed(2)}ms  \n`;
            markdown += `**Maximum:** ${maxMs.toFixed(2)}ms  \n`;
            markdown += `**Iterations:** ${iterations}\n\n`;
            markdown += `---\n\n`;
        });
        
        return markdown;
    }
}

/**
 * Enhanced test runner with better error handling and validation
 */
export class RefactoredTestRunner {
    constructor() {
        this.isRunning = false;
    }
    
    static async submitResultsToServer(results, testType) {
        try {
            const markdown = testType === 'performance' 
                ? TestResultFormatter.formatPerformanceAsMarkdown(results)
                : TestResultFormatter.formatAsMarkdown(results, 'Correctness');
            
            const response = await fetch('/api/test/results', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify({
                    test_type: testType,
                    results: results,
                    markdown: markdown
                })
            });
            
            if (response.ok) {
                const result = await response.json();
                console.log(`Results submitted to server: ${result.file_path}`);
            }
        } catch (error) {
            console.error('Failed to submit results to server:', error.message);
        }
    }
    
    async runAllTests() {
        if (this.isRunning) {
            throw new Error('Tests are already running');
        }
        
        this.isRunning = true;
        console.log('🧪 Starting Comprehensive Test Suite...\n');
        
        const testSuites = [
            // User management tests
            { name: 'User Registration', fn: testUserRegistration },
            { name: 'User Login', fn: testUserLogin },
            { name: 'E2E Key Retrieval', fn: testE2EKeyRetrieval },
            
            // Direct chat tests
            { name: 'Direct Chat Encryption', fn: testDirectChatEncryption },
            { name: 'Passphrase Validation', fn: testPassphraseValidation },
            { name: 'Multiple Message Exchange', fn: testMultipleMessageExchange },
            
            // Pre-key tests  
            { name: 'Pre-Key Generation', fn: testPreKeyGeneration },
            { name: 'Signed Pre-Key Verification', fn: testSignedPreKeyVerification },
            { name: 'Pre-Key Storage', fn: testPreKeyStorage },
            { name: 'Public Key Bundle With Pre-Keys', fn: testPublicKeyBundleWithPreKeys },
            
            // TBGDH group chat tests
            { name: 'TBGDH Tree Construction', fn: testTreeConstruction },
            { name: 'TBGDH DH Key Computation', fn: testDHKeyComputation },
            { name: 'Signed Pre-Key Signature Verification', fn: testSignedPreKeySignature },
            { name: 'TBGDH Proxy Branches', fn: testProxyBranches },
            { name: 'TBGDH Member Operations', fn: testMemberOperations },
            { name: 'TBGDH Message Encryption', fn: testGroupMessageEncryption },
            { name: 'TBGDH Tree Serialization', fn: testTreeSerialization },
            { name: 'GroupChatCrypto Integration', fn: testGroupChatCryptoIntegration },
            { name: 'TBGDH Version Synchronization', fn: testVersionSynchronization },
            { name: 'TBGDH Group Creation with Offline Members', fn: testGroupCreationWithOfflineMembers },
            { name: 'TBGDH Group Secret Consistency', fn: testGroupSecretConsistency },
            { name: 'TBGDH Proxy Member Message Flow', fn: testProxyMemberMessageFlow },
            { name: 'TBGDH Large Group with Proxies', fn: testLargeGroupWithProxies },
        ];
        
        const allResults = [];
        let totalPassed = 0;
        let totalFailed = 0;
        
        try {
            for (const testSuite of testSuites) {
                console.log(`Running ${testSuite.name}...`);
                
                try {
                    const result = await testSuite.fn();
                    
                    // Validate result structure
                    if (!result || typeof result.passed !== 'number' || typeof result.failed !== 'number') {
                        throw new Error('Invalid test result structure');
                    }
                    
                    allResults.push(result);
                    totalPassed += result.passed;
                    totalFailed += result.failed;
                    
                    const status = result.failed === 0 ? '✅' : result.passed > result.failed ? '⚠️' : '❌';
                    console.log(`${status} ${result.name}: ${result.passed} passed, ${result.failed} failed`);
                    
                    // Log errors if any
                    if (result.errors && result.errors.length > 0) {
                        console.log(`   Errors: ${result.errors.length}`);
                        result.errors.forEach(error => console.log(`     - ${error}`));
                    }
                    
                } catch (error) {
                    console.error(`❌ ${testSuite.name} failed with error:`, error);
                    allResults.push({
                        name: testSuite.name,
                        passed: 0,
                        failed: 1,
                        errors: [`Test suite error: ${error.message}`]
                    });
                    totalFailed += 1;
                }
                
                console.log(''); // Empty line for readability
            }
            
            // Print summary
            console.log(`\n🎯 Test Summary:`);
            console.log(`Total Tests: ${totalPassed + totalFailed}`);
            console.log(`Passed: ${totalPassed}`);
            console.log(`Failed: ${totalFailed}`);
            console.log(`Success Rate: ${((totalPassed / (totalPassed + totalFailed)) * 100).toFixed(1)}%\n`);
            
            return allResults;
            
        } finally {
            this.isRunning = false;
        }
    }
    
    async runTBGDHTests() {
        if (this.isRunning) {
            throw new Error('Tests are already running');
        }
        
        this.isRunning = true;
        console.log('🌳 Starting TBGDH Test Suite...\n');
        
        const testSuites = [
            { name: 'TBGDH Tree Construction', fn: testTreeConstruction },
            { name: 'TBGDH DH Key Computation', fn: testDHKeyComputation },
            { name: 'Signed Pre-Key Signature Verification', fn: testSignedPreKeySignature },
            { name: 'TBGDH Proxy Branches', fn: testProxyBranches },
            { name: 'TBGDH Member Operations', fn: testMemberOperations },
            { name: 'TBGDH Message Encryption', fn: testGroupMessageEncryption },
            { name: 'TBGDH Tree Serialization', fn: testTreeSerialization },
            { name: 'GroupChatCrypto Integration', fn: testGroupChatCryptoIntegration },
            { name: 'TBGDH Version Synchronization', fn: testVersionSynchronization }
        ];
        
        const allResults = [];
        let totalPassed = 0;
        let totalFailed = 0;
        
        try {
            for (const testSuite of testSuites) {
                console.log(`Running ${testSuite.name}...`);
                
                try {
                    const result = await testSuite.fn();
                    
                    if (!result || typeof result.passed !== 'number' || typeof result.failed !== 'number') {
                        throw new Error('Invalid test result structure');
                    }
                    
                    allResults.push(result);
                    totalPassed += result.passed;
                    totalFailed += result.failed;
                    
                    const status = result.failed === 0 ? '✅' : result.passed > result.failed ? '⚠️' : '❌';
                    console.log(`${status} ${result.name}: ${result.passed} passed, ${result.failed} failed`);
                    
                    if (result.errors && result.errors.length > 0) {
                        console.log(`   Errors: ${result.errors.length}`);
                        result.errors.forEach(error => console.log(`     - ${error}`));
                    }
                    
                } catch (error) {
                    console.error(`❌ ${testSuite.name} failed with error:`, error);
                    allResults.push({
                        name: testSuite.name,
                        passed: 0,
                        failed: 1,
                        errors: [`Test suite error: ${error.message}`]
                    });
                    totalFailed += 1;
                }
                
                console.log('');
            }
            
            console.log(`\n🎯 TBGDH Test Summary:`);
            console.log(`Total Tests: ${totalPassed + totalFailed}`);
            console.log(`Passed: ${totalPassed}`);
            console.log(`Failed: ${totalFailed}`);
            console.log(`Success Rate: ${((totalPassed / (totalPassed + totalFailed)) * 100).toFixed(1)}%\n`);
            
            return allResults;
            
        } finally {
            this.isRunning = false;
        }
    }
    
    async runPerformanceTests() {
        if (this.isRunning) {
            throw new Error('Tests are already running');
        }
        
        this.isRunning = true;
        console.log('🏃 Starting Performance Tests...\n');
        
        try {
            const results = await runAllPerformanceProfiles();
            
            console.log('\n📊 Performance Summary:');
            results.forEach(r => {
                const rating = r.avgMs < 10 ? '🚀' : r.avgMs < 50 ? '✅' : r.avgMs < 100 ? '⚠️' : '❌';
                console.log(`${rating} ${r.name}: avg=${r.avgMs.toFixed(2)}ms, min=${r.minMs.toFixed(2)}ms, max=${r.maxMs.toFixed(2)}ms`);
            });
            
            return results;
            
        } finally {
            this.isRunning = false;
        }
    }
    
    /**
     * Run tests and export results as markdown
     */
    async runAndExport(testType = 'all') {
        let results;
        let markdown;
        
        if (testType === 'all') {
            results = await this.runAllTests();
            markdown = TestResultFormatter.formatAsMarkdown(results, 'Correctness');
        } else if (testType === 'tbgdh') {
            results = await this.runTBGDHTests();
            markdown = TestResultFormatter.formatAsMarkdown(results, 'TBGDH');
        } else if (testType === 'performance') {
            results = await this.runPerformanceTests();
            markdown = TestResultFormatter.formatPerformanceAsMarkdown(results);
        } else {
            throw new Error(`Unknown test type: ${testType}`);
        }
        
        return { results, markdown };
    }
}

// Export functions for backward compatibility
export async function runAllTests() {
    const runner = new RefactoredTestRunner();
    const results = await runner.runAllTests();
    
    // Generate markdown output
    const markdown = TestResultFormatter.formatAsMarkdown(results, 'Correctness');
    console.log('\n' + markdown);
    
    // Also submit results to server for Playwright integration
    await RefactoredTestRunner.submitResultsToServer(results, 'correctness');
    
    return results;
}

export async function runTBGDHTests() {
    const runner = new RefactoredTestRunner();
    const results = await runner.runTBGDHTests();
    
    // Generate markdown output
    const markdown = TestResultFormatter.formatAsMarkdown(results, 'TBGDH');
    console.log('\n' + markdown);
    
    // Submit results to server for Playwright integration
    await RefactoredTestRunner.submitResultsToServer(results, 'correctness');
    
    return results;
}

export async function runPerformanceTests() {
    const runner = new RefactoredTestRunner();
    const results = await runner.runPerformanceTests();
    
    // Generate markdown output
    const markdown = TestResultFormatter.formatPerformanceAsMarkdown(results);
    console.log('\n' + markdown);
    
    // Also submit results to server for Playwright integration
    await RefactoredTestRunner.submitResultsToServer(results, 'performance');
    
    return results;
}
