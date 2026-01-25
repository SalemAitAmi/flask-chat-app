import { test, expect } from '@playwright/test';

test.describe('Authentication', () => {
  test('user can register', async ({ page }) => {
    const username = `testuser_${Date.now()}`;
    const password = 'testpassword123';
    const e2ePassphrase = 'e2epassphrase456';

    await page.goto('/register');

    await page.fill('#username', username);
    await page.fill('#password', password);
    await page.fill('#confirm-password', password);
    await page.fill('#e2e-passphrase', e2ePassphrase);

    await page.click('button[type="submit"]');

    // Should redirect to chats page (React SPA handles routing)
    await page.waitForURL(/.*\/chat/, { timeout: 15000 });

    // Username data attribute should be present
    const usernameElement = await page.locator('[data-username]');
    await expect(usernameElement).toHaveAttribute('data-username', username);
  });

  test('user can login', async ({ page }) => {
    const username = `logintest_${Date.now()}`;
    const password = 'loginpassword123';
    const e2ePassphrase = 'logine2epassphrase456';

    // Register first
    await page.goto('/register');
    await page.fill('#username', username);
    await page.fill('#password', password);
    await page.fill('#confirm-password', password);
    await page.fill('#e2e-passphrase', e2ePassphrase);
    await page.click('button[type="submit"]');

    await page.waitForURL(/.*\/chat/, { timeout: 15000 });

    // Wait for crypto initialization
    await page.waitForFunction(() => {
      return window.cryptoManager && window.cryptoManager.isInitialized();
    }, { timeout: 30000 });

    // Logout
    await page.click('a[href="/logout"]');
    await page.waitForURL(/.*\/login/);

    // Login
    await page.fill('#username', username);
    await page.fill('#password', password);
    await page.click('button[type="submit"]');

    await page.waitForURL(/.*\/chat/, { timeout: 15000 });

    // Handle passphrase modal if it appears
    const modal = page.locator('#passphrase-modal');
    if (await modal.isVisible({ timeout: 2000 }).catch(() => false)) {
      await page.fill('#passphrase-input', e2ePassphrase);
      await page.click('#passphrase-ok');
      await page.waitForTimeout(500);
    }
  });

  test('user can logout', async ({ page }) => {
    const username = `logouttest_${Date.now()}`;
    const password = 'logoutpassword123';
    const e2ePassphrase = 'logoute2epassphrase456';

    await page.goto('/register');
    await page.fill('#username', username);
    await page.fill('#password', password);
    await page.fill('#confirm-password', password);
    await page.fill('#e2e-passphrase', e2ePassphrase);
    await page.click('button[type="submit"]');

    await page.waitForURL(/.*\/chat/, { timeout: 15000 });

    await page.waitForFunction(() => {
      return window.cryptoManager && window.cryptoManager.isInitialized();
    }, { timeout: 30000 });

    await page.click('a[href="/logout"]');
    await page.waitForURL(/.*\/login/);
  });

  test('session is invalidated after logout', async ({ page }) => {
    const username = `sessiontest_${Date.now()}`;
    const password = 'sessionpass123';
    const e2ePassphrase = 'sessione2epass456';

    await page.goto('/register');
    await page.fill('#username', username);
    await page.fill('#password', password);
    await page.fill('#confirm-password', password);
    await page.fill('#e2e-passphrase', e2ePassphrase);
    await page.click('button[type="submit"]');

    await page.waitForURL(/.*\/chat/, { timeout: 15000 });

    await page.waitForFunction(() => {
      return window.cryptoManager && window.cryptoManager.isInitialized();
    }, { timeout: 30000 });

    await page.click('a[href="/logout"]');
    await page.waitForURL(/.*\/login/);

    // Try to access protected page
    await page.goto('/chat', { waitUntil: 'networkidle' });
    const finalUrl = page.url();

    // Should be redirected to login
    expect(finalUrl).toContain('/login');
  });

  test('invalid credentials are rejected', async ({ page }) => {
    await page.goto('/login');
    await page.fill('#username', 'nonexistent');
    await page.fill('#password', 'wrongpassword');
    await page.click('button[type="submit"]');

    // Should stay on login page
    await expect(page).toHaveURL(/.*\/login/);
  });
});