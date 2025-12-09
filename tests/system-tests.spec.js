const { test, expect } = require('@playwright/test');

test.describe('System Tests', () => {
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
    // Click the test button
    await page.click('#run-tests-btn');
    
    // Wait for tests to complete (look for results submission)
    const responsePromise = page.waitForResponse(
      response => response.url().includes('/api/test/results') && response.status() === 200
    );
    
    const response = await responsePromise;
    const data = await response.json();
    
    expect(data.status).toBe('OK');
    expect(data.file_path).toBeTruthy();
    
    console.log(`Test results saved to: ${data.file_path}`);
  });

  test('run performance tests', async ({ page }) => {
    // Click the performance test button
    await page.click('#run-perf-tests-btn');
    
    // Wait for tests to complete
    const responsePromise = page.waitForResponse(
      response => response.url().includes('/api/test/results') && response.status() === 200,
      { timeout: 300000 } // 5 minute timeout for performance tests
    );
    
    const response = await responsePromise;
    const data = await response.json();
    
    expect(data.status).toBe('OK');
    expect(data.test_count).toBeGreaterThan(0);
    
    console.log(`Performance test results saved to: ${data.file_path}`);
  });
});