/**
 * Simplified Playwright test runner that just clicks the test buttons
 * and waits for results via the API endpoint.
 */

const { chromium } = require('playwright');
const { spawn } = require('child_process');
const fs = require('fs').promises;
const path = require('path');

class SimplifiedPlaywrightRunner {
    constructor() {
        this.browser = null;
        this.page = null;
        this.flaskProcess = null;
        this.appUrl = 'http://localhost:9090';
        this.testResultsReceived = false;
    }

    async startFlaskApp(hardReset = false) {
        console.log('Starting Flask application...');
        
        const args = ['app.py'];
        if (hardReset) {
            args.push('--hard');
        }
        
        return new Promise((resolve, reject) => {
            this.flaskProcess = spawn('python', args, {
                stdio: ['pipe', 'pipe', 'pipe']
            });

            let startupTimeout;
            let hasResolved = false;

            this.flaskProcess.stdout.on('data', (data) => {
                const output = data.toString();
                // Look for Flask startup indicators
                if (output.includes('Running on') || output.includes('Restarting with')) {
                    if (!hasResolved) {
                        hasResolved = true;
                        clearTimeout(startupTimeout);
                        setTimeout(resolve, 3000); // Give Flask time to fully initialize
                    }
                }
            });

            this.flaskProcess.stderr.on('data', (data) => {
                // Only log actual errors, not warnings
                const output = data.toString();
                if (!output.includes('UserWarning') && !output.includes('flask_limiter')) {
                    console.error('Flask stderr:', output);
                }
            });

            this.flaskProcess.on('error', (error) => {
                if (!hasResolved) {
                    hasResolved = true;
                    clearTimeout(startupTimeout);
                    reject(error);
                }
            });

            this.flaskProcess.on('exit', (code, signal) => {
                if (code !== 0 && code !== null && !hasResolved) {
                    hasResolved = true;
                    clearTimeout(startupTimeout);
                    reject(new Error(`Flask process exited with code ${code}`));
                }
            });

            // Timeout fallback
            startupTimeout = setTimeout(() => {
                if (!hasResolved) {
                    hasResolved = true;
                    resolve(); // Assume it started
                }
            }, 15000);
        });
    }

    async stopFlaskApp() {
        if (this.flaskProcess && !this.flaskProcess.killed) {
            console.log('Stopping Flask application...');
            
            // Try graceful shutdown first
            this.flaskProcess.kill('SIGTERM');
            
            // Wait for process to exit
            return new Promise((resolve) => {
                let resolved = false;
                
                this.flaskProcess.on('exit', () => {
                    if (!resolved) {
                        resolved = true;
                        resolve();
                    }
                });
                
                // Force kill after 5 seconds
                setTimeout(() => {
                    if (!resolved && !this.flaskProcess.killed) {
                        this.flaskProcess.kill('SIGKILL');
                        resolved = true;
                        resolve();
                    }
                }, 5000);
            });
        }
    }

    async initBrowser() {
        console.log('Starting headless browser...');
        
        this.browser = await chromium.launch({
            headless: true,
            args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage']
        });
        
        this.page = await this.browser.newPage();
        
        // Set up console logging
        this.page.on('console', (msg) => {
            const text = msg.text();
            if (msg.type() === 'error') {
                console.log(`Browser Error: ${text}`);
            } else if (text.includes('# Correctness Test Results') || text.includes('# Performance Test Results')) {
                // Capture and display markdown results
                console.log('\nTest Results:\n' + text);
            } else if (text.includes('Results submitted to server:')) {
                console.log(text);
            }
        });
        
        this.page.on('pageerror', (error) => {
            console.error(`Page Error: ${error.message}`);
        });
    }

    async closeBrowser() {
        if (this.page) {
            await this.page.close();
            this.page = null;
        }
        
        if (this.browser) {
            console.log('Closing browser...');
            await this.browser.close();
            this.browser = null;
        }
    }

    async waitForApp(maxRetries = 20) {
        console.log('Waiting for Flask app to be ready...');
        
        for (let i = 0; i < maxRetries; i++) {
            try {
                const response = await this.page.goto(this.appUrl, { 
                    waitUntil: 'networkidle',
                    timeout: 3000 
                });
                
                if (response && response.ok()) {
                    console.log('Flask app is ready');
                    return true;
                }
            } catch (error) {
                // App not ready yet
            }
            
            await new Promise(resolve => setTimeout(resolve, 2000));
        }
        
        throw new Error('Flask app failed to start within timeout');
    }

    async executeTests(testType = 'all') {
        console.log(`Executing ${testType} tests...`);
        
        // Navigate to home page where test buttons are
        await this.page.goto(this.appUrl);
        await this.page.waitForLoadState('networkidle');
        
        // Wait for test buttons to be available
        try {
            await this.page.waitForSelector('#run-tests-btn', { timeout: 10000 });
        } catch (error) {
            throw new Error('Test buttons not found on page');
        }
        
        // Set up response listener for test results BEFORE clicking
        let resultReceived = false;
        let testResults = null;
        
        this.page.on('response', async (response) => {
            try {
                if (response.url().includes('/api/test/results') && response.status() === 200) {
                    const responseData = await response.json();
                    testResults = responseData;
                    resultReceived = true;
                }
            } catch (error) {
                console.error('Error processing test results response:', error.message);
            }
        });
        
        // Click the appropriate test button
        if (testType === 'performance') {
            await this.page.click('#run-perf-tests-btn');
        } else {
            await this.page.click('#run-tests-btn');
        }
        
        // Wait for tests to complete with a reasonable timeout
        const testTimeout = 300000; // 5 minutes
        const startTime = Date.now();
        
        while (!resultReceived && (Date.now() - startTime) < testTimeout) {
            await new Promise(resolve => setTimeout(resolve, 1000));
            
            // Check if there are any error messages on the page
            const errorElements = await this.page.$$('.bg-red-900');
            if (errorElements.length > 0) {
                const errorText = await errorElements[0].textContent();
                if (errorText && errorText.includes('failed')) {
                    throw new Error(`Test execution failed: ${errorText}`);
                }
            }
        }
        
        if (!resultReceived) {
            throw new Error('Test execution timeout - no results received');
        }
        
        console.log(`Tests completed successfully`);
        console.log(`Results saved to: ${testResults.file_path}`);
        console.log(`Total tests: ${testResults.test_count}`);
        
        return testResults;
    }

    async runTests(testType = 'all', hardReset = false) {
        try {
            await this.startFlaskApp(hardReset);
            await this.initBrowser();
            await this.waitForApp();
            const results = await this.executeTests(testType);
            return results;
        } finally {
            await this.closeBrowser();
            await this.stopFlaskApp();
            // Give extra time for cleanup
            await new Promise(resolve => setTimeout(resolve, 2000));
        }
    }
}

async function main() {
    const args = process.argv.slice(2);
    
    let testType = 'all';
    let hardReset = false;
    
    if (args.includes('--perf-test') || args.includes('--test-perf')) {
        testType = 'performance';
    }
    
    if (args.includes('--hard') || args.includes('--test-hard')) {
        hardReset = true;
    }
    
    if (args.length === 0 || args.includes('--help')) {
        console.log(`
Simplified Playwright Test Runner

Usage: node simplified-playwright-runner.js [options]

Options:
  --test           Run correctness tests
  --test-perf      Run performance tests  
  --test-hard      Run with hard database reset
  --help           Show this help

Examples:
  node simplified-playwright-runner.js --test
  node simplified-playwright-runner.js --test-perf
  node simplified-playwright-runner.js --test-hard --test
        `);
        return;
    }
    
    const runner = new SimplifiedPlaywrightRunner();
    
    console.log('Starting Playwright Test Runner');
    console.log(`Test type: ${testType}`);
    console.log(`Hard reset: ${hardReset}`);
    console.log('');
    
    try {
        const results = await runner.runTests(testType, hardReset);
        
        console.log('');
        console.log('Test execution completed successfully');
        console.log(`Results file: ${results.file_path}`);
        console.log(`Test count: ${results.test_count}`);
        
        process.exit(0);
        
    } catch (error) {
        console.error('');
        console.error('Test execution failed');
        console.error(`Error: ${error.message}`);
        process.exit(1);
    }
}

// Handle process termination gracefully
process.on('SIGINT', () => {
    console.log('\nReceived interrupt signal, shutting down...');
    process.exit(0);
});

process.on('SIGTERM', () => {
    console.log('\nReceived terminate signal, shutting down...');
    process.exit(0);
});

if (require.main === module) {
    main().catch(error => {
        console.error('Fatal error:', error);
        process.exit(1);
    });
}

module.exports = { SimplifiedPlaywrightRunner };
