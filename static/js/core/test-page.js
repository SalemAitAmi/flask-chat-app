/**
 * Test page functionality module.
 * Handles test suite execution from the UI.
 * @module core/test-page
 */

import { RefactoredTestRunner } from '../test/refactored-test-runner.js';

/**
 * Initialize test page functionality.
 */
export function initTestPage() {
    // Check if we're on the test page
    if (!document.getElementById('run-correctness-tests')) return;

    console.log('🧪 Test Page initialized');

    // Console output capture
    const consoleOutput = document.getElementById('console-output');
    const originalLog = console.log;
    const originalError = console.error;
    const originalWarn = console.warn;
    
    function addToConsole(message, type = 'log') {
        const timestamp = new Date().toLocaleTimeString();
        const prefix = type === 'error' ? '❌' : type === 'warn' ? '⚠️' : '📝';
        consoleOutput.textContent += `[${timestamp}] ${prefix} ${message}\n`;
        consoleOutput.scrollTop = consoleOutput.scrollHeight;
    }
    
    // Override console methods to capture all output
    console.log = function(...args) {
        addToConsole(args.join(' '), 'log');
        originalLog.apply(console, args);
    };
    
    console.error = function(...args) {
        addToConsole(args.join(' '), 'error');
        originalError.apply(console, args);
    };
    
    console.warn = function(...args) {
        addToConsole(args.join(' '), 'warn');
        originalWarn.apply(console, args);
    };
    
    // Test execution functions
    async function runTests(testType) {
        const statusDiv = document.getElementById('test-status');
        const resultsDiv = document.getElementById('test-results');
        const resultsContent = document.getElementById('results-content');
        
        // Show status
        statusDiv.classList.remove('hidden');
        resultsDiv.classList.add('hidden');
        
        // Clear previous output
        consoleOutput.textContent = '';
        
        try {
            console.log(`🚀 Starting ${testType} tests...`);
            
            const runner = new RefactoredTestRunner();
            const { results, markdown } = await runner.runAndExport(testType);
            
            console.log(`✅ Tests completed! Submitting results...`);
            
            // Submit results to server
            const response = await fetch('/api/test/results', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify({
                    test_type: testType === 'performance' ? 'performance' : 'correctness',
                    results: results,
                    markdown: markdown
                })
            });
            
            const result = await response.json();
            
            if (result.status === 'OK') {
                console.log(`📁 Results saved to: ${result.file_path}`);
                console.log(`📊 Total test count: ${result.test_count}`);
                
                // Display markdown results
                resultsContent.innerHTML = `
                    <div class="bg-green-900 border border-green-600 rounded p-4 mb-4">
                        <h4 class="font-bold text-green-200">✅ Tests Completed Successfully</h4>
                        <p class="text-green-300">Results saved to: ${result.file_path}</p>
                        <p class="text-green-300">Total tests: ${result.test_count}</p>
                    </div>
                    <div class="whitespace-pre-wrap text-sm">${markdown}</div>
                `;
                
                statusDiv.classList.add('hidden');
                resultsDiv.classList.remove('hidden');
            } else {
                throw new Error(result.message || 'Failed to save results');
            }
            
        } catch (error) {
            console.error(`❌ Test execution failed: ${error.message}`);
            
            resultsContent.innerHTML = `
                <div class="bg-red-900 border border-red-600 rounded p-4">
                    <h4 class="font-bold text-red-200">❌ Test Execution Failed</h4>
                    <p class="text-red-300">${error.message}</p>
                    <p class="text-red-400 text-sm mt-2">Check the console output for more details.</p>
                </div>
            `;
            
            statusDiv.classList.add('hidden');
            resultsDiv.classList.remove('hidden');
        }
    }
    
    // Button event listeners
    document.getElementById('run-correctness-tests').addEventListener('click', () => {
        runTests('all');
    });
    
    document.getElementById('run-performance-tests').addEventListener('click', () => {
        runTests('performance');
    });
    
    // Initial console message
    console.log('🧪 Test Suite Runner initialized');
    console.log('Click a button above to run tests');
}