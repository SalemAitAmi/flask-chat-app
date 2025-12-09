/**
 * System test suite runner with server-driven auto-execution.
 * @module test/system/test-runner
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
import { runAllPerformanceProfiles } from './performance-tests.js';

/**
 * Test result formatter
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
            markdown += `**Average:** ${parseFloat(avgMs).toFixed(2)}ms  \n`;
            markdown += `**Minimum:** ${parseFloat(minMs).toFixed(2)}ms  \n`;
            markdown += `**Maximum:** ${parseFloat(maxMs).toFixed(2)}ms  \n`;
            markdown += `**Iterations:** ${iterations}\n\n`;
            markdown += `---\n\n`;
        });
        
        return markdown;
    }
}

/**
 * Submit results to server
 */
async function submitResultsToServer(results, testType) {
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
            return true;
        }
        return false;
    } catch (error) {
        console.error('Failed to submit results to server:', error.message);
        return false;
    }
}

/**
 * Run all system/correctness tests
 */
export async function runAllTests() {
    console.log('🧪 Starting System Test Suite...\n');
    
    const testSuites = [
        { name: 'User Registration', fn: testUserRegistration },
        { name: 'User Login', fn: testUserLogin },
        { name: 'E2E Key Retrieval', fn: testE2EKeyRetrieval },
        { name: 'Direct Chat Encryption', fn: testDirectChatEncryption },
        { name: 'Passphrase Validation', fn: testPassphraseValidation },
        { name: 'Multiple Message Exchange', fn: testMultipleMessageExchange },
        { name: 'Pre-Key Generation', fn: testPreKeyGeneration },
        { name: 'Signed Pre-Key Verification', fn: testSignedPreKeyVerification },
        { name: 'Pre-Key Storage', fn: testPreKeyStorage },
        { name: 'Public Key Bundle With Pre-Keys', fn: testPublicKeyBundleWithPreKeys },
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
    }
    
    // Print summary
    console.log(`\n🎯 Test Summary:`);
    console.log(`Total Tests: ${totalPassed + totalFailed}`);
    console.log(`Passed: ${totalPassed}`);
    console.log(`Failed: ${totalFailed}`);
    console.log(`Success Rate: ${((totalPassed / (totalPassed + totalFailed)) * 100).toFixed(1)}%\n`);
    
    // Print markdown to console
    const markdown = TestResultFormatter.formatAsMarkdown(allResults, 'Correctness');
    console.log('\n' + markdown);
    
    // Submit to server
    await submitResultsToServer(allResults, 'correctness');
    
    return allResults;
}

/**
 * Run performance tests
 */
export async function runPerformanceTests() {
    console.log('🏃 Starting Performance Tests...\n');
    
    const results = await runAllPerformanceProfiles();
    
    console.log('\n📊 Performance Summary:');
    results.forEach(r => {
        const rating = r.avgMs < 10 ? '🚀' : r.avgMs < 50 ? '✅' : r.avgMs < 100 ? '⚠️' : '❌';
        console.log(`${rating} ${r.name}: avg=${parseFloat(r.avgMs).toFixed(2)}ms`);
    });
    
    // Print markdown to console
    const markdown = TestResultFormatter.formatPerformanceAsMarkdown(results);
    console.log('\n' + markdown);
    
    // Submit to server
    await submitResultsToServer(results, 'performance');
    
    return results;
}

/**
 * Check server test configuration and auto-run if needed
 */
export async function checkAndAutoRun() {
    try {
        const response = await fetch('/api/test/config');
        if (!response.ok) {
            console.log('Test config not available');
            return null;
        }
        
        const config = await response.json();
        console.log('Test config:', config);
        
        if (config.autoRun) {
            console.log(`Auto-running ${config.mode} tests...`);
            
            if (config.mode === 'performance') {
                return await runPerformanceTests();
            } else if (config.mode === 'system') {
                return await runAllTests();
            }
        }
        
        return null;
    } catch (error) {
        console.log('Failed to check test config:', error.message);
        return null;
    }
}