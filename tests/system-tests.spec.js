const { test, expect } = require('@playwright/test');

test.describe('System Tests', () => {
  // Set longer timeout for system tests - 3 minutes per test
  test.setTimeout(180000);

  test.beforeEach(async ({ page }) => {
    // Create a test user and login
    const username = `systest_${Date.now()}`;
    const password = 'testpass123';
    const e2ePassphrase = 'teste2epass456';

    await page.goto('/register');
    await page.fill('#username', username);
    await page.fill('#password', password);
    await page.fill('#confirm-password', password);
    await page.fill('#e2e-passphrase', e2ePassphrase);
    await page.click('button[type="submit"]');
    
    await expect(page).toHaveURL(/.*\/chat/);
  });

  test('run correctness tests', async ({ page }) => {
    // Navigate to test page directly
    await page.goto('/test');
    
    // Set up console listener to capture test results
    const consoleMessages = [];
    page.on('console', msg => {
      consoleMessages.push({
        type: msg.type(),
        text: msg.text()
      });
    });
    
    // Click the correctness test button
    await page.click('#run-correctness-tests');
    
    // Wait for tests to complete with longer timeout - 3 minutes
    const responsePromise = page.waitForResponse(
      response => response.url().includes('/api/test/results') && response.status() === 200,
      { timeout: 180000 }
    );
    
    const response = await responsePromise;
    const data = await response.json();
    
    expect(data.status).toBe('OK');
    expect(data.file_path).toBeTruthy();
    
    // Parse the test results from the response
    let totalPassed = 0;
    let totalFailed = 0;
    const failedTests = [];
    
    if (data.results && Array.isArray(data.results)) {
      for (const result of data.results) {
        const passed = parseInt(result.passed) || 0;
        const failed = parseInt(result.failed) || 0;
        
        totalPassed += passed;
        totalFailed += failed;
        
        if (failed > 0) {
          failedTests.push({
            name: result.name,
            failed: failed,
            errors: result.errors || []
          });
        }
      }
    }
    
    console.log(`Test results: ${totalPassed} passed, ${totalFailed} failed`);
    console.log(`Results saved to: ${data.file_path}`);
    
    if (failedTests.length > 0) {
      console.log('\nFailed tests:');
      for (const test of failedTests) {
        console.log(`- ${test.name}: ${test.failed} failures`);
        if (test.errors.length > 0) {
          for (const error of test.errors) {
            console.log(`  * ${error}`);
          }
        }
      }
    }
    
    // Fail the Playwright test if any unit tests failed
    expect(totalFailed, `${totalFailed} unit test(s) failed. Check ${data.file_path} for details.`).toBe(0);
  });

  test('run performance tests', async ({ page }) => {
    // Navigate to test page directly
    await page.goto('/test');
    
    // Click the performance test button
    await page.click('#run-performance-tests');
    
    // Wait for tests to complete with longer timeout - 5 minutes for performance tests
    const responsePromise = page.waitForResponse(
      response => response.url().includes('/api/test/results') && response.status() === 200,
      { timeout: 300000 }
    );
    
    const response = await responsePromise;
    const data = await response.json();
    
    expect(data.status).toBe('OK');
    expect(data.test_count).toBeGreaterThan(0);
    
    console.log(`Performance test results saved to: ${data.file_path}`);
  });
});