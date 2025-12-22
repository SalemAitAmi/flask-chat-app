const { test, expect } = require('@playwright/test');

test.describe('Authentication', () => {
  test('user can register', async ({ page }) => {
    // Generate unique username
    const username = `testuser_${Date.now()}`;
    const password = 'testpassword123';
    const e2ePassphrase = 'e2epassphrase456';

    await page.goto('/register');
    
    await page.fill('#username', username);
    await page.fill('#password', password);
    await page.fill('#confirm-password', password);
    await page.fill('#e2e-passphrase', e2ePassphrase);
    
    await page.click('button[type="submit"]');
    
    // Should redirect to chats page
    await expect(page).toHaveURL(/.*\/chat/, { timeout: 10000 });
    
    // Username should be displayed
    const usernameElement = await page.locator('[data-username]');
    await expect(usernameElement).toHaveAttribute('data-username', username);
  });

  test('user can login', async ({ page }) => {
    // First create a user
    const username = `logintest_${Date.now()}`;
    const password = 'loginpassword123';
    const e2ePassphrase = 'logine2epassphrase456';

    // Register
    await page.goto('/register');
    await page.fill('#username', username);
    await page.fill('#password', password);
    await page.fill('#confirm-password', password);
    await page.fill('#e2e-passphrase', e2ePassphrase);
    await page.click('button[type="submit"]');
    
    await expect(page).toHaveURL(/.*\/chat/, { timeout: 10000 });
    
    // Wait for initialization to complete
    await page.waitForFunction(() => !document.body.hasAttribute('data-crypto-initializing'), { timeout: 10000 });
    
    // Logout
    await page.click('a[href="/logout"]');
    await expect(page).toHaveURL(/.*\/login/);
    
    // Login
    await page.fill('#username', username);
    await page.fill('#password', password);
    await page.click('button[type="submit"]');
    
    // Should be back on chats page
    await expect(page).toHaveURL(/.*\/chat/, { timeout: 10000 });
    
    // Check if passphrase modal appears
    const modal = await page.locator('#passphrase-modal');
    if (await modal.isVisible()) {
      // Enter passphrase if modal appears
      await page.fill('#passphrase-input', e2ePassphrase);
      await page.click('#passphrase-ok');
      await page.waitForTimeout(500);
    }
  });

  test('user can logout', async ({ page }) => {
    // Create and login a user
    const username = `logouttest_${Date.now()}`;
    const password = 'logoutpassword123';
    const e2ePassphrase = 'logoute2epassphrase456';

    await page.goto('/register');
    await page.fill('#username', username);
    await page.fill('#password', password);
    await page.fill('#confirm-password', password);
    await page.fill('#e2e-passphrase', e2ePassphrase);
    await page.click('button[type="submit"]');
    
    await expect(page).toHaveURL(/.*\/chat/, { timeout: 10000 });
    
    // Wait for initialization to complete
    await page.waitForFunction(() => !document.body.hasAttribute('data-crypto-initializing'), { timeout: 10000 });
    
    // Logout
    await page.click('a[href="/logout"]');
    
    // Should redirect to login page
    await expect(page).toHaveURL(/.*\/login/);
  });

  test('session is invalidated after logout', async ({ page }) => {
    // Create and login a user
    const username = `sessiontest_${Date.now()}`;
    const password = 'sessionpass123';
    const e2ePassphrase = 'sessione2epass456';

    await page.goto('/register');
    await page.fill('#username', username);
    await page.fill('#password', password);
    await page.fill('#confirm-password', password);
    await page.fill('#e2e-passphrase', e2ePassphrase);
    await page.click('button[type="submit"]');
    
    await expect(page).toHaveURL(/.*\/chat/, { timeout: 10000 });
    
    // Wait for initialization
    await page.waitForFunction(() => !document.body.hasAttribute('data-crypto-initializing'), { timeout: 10000 });
    
    // Logout
    await page.click('a[href="/logout"]');
    await expect(page).toHaveURL(/.*\/login/);
    
    // Try to access protected page
    const response = await page.goto('/chat', { waitUntil: 'networkidle' });
    
    // Should get redirected to login (302/303) or get unauthorized (401)
    // Flask-Login typically redirects to login page
    const finalUrl = page.url();
    
    if (finalUrl.includes('/login')) {
      // Properly redirected - this is expected behavior
      expect(finalUrl).toContain('/login');
    } else {
      // Check for error page content
      const pageContent = await page.content();
      
      // Flask's default 401 error page contains "Unauthorized"
      if (pageContent.includes('Unauthorized') || pageContent.includes('401')) {
        // This is acceptable - session was invalidated
        expect(pageContent).toMatch(/Unauthorized|401/);
      } else {
        // Unexpected state
        throw new Error(`Unexpected behavior after logout. URL: ${finalUrl}`);
      }
    }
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