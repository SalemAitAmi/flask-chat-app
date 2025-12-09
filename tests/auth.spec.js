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
    await expect(page).toHaveURL(/.*\/chat/);
    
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
    
    await expect(page).toHaveURL(/.*\/chat/);
    
    // Logout
    await page.click('a[href="/logout"]');
    await expect(page).toHaveURL(/.*\/login/);
    
    // Login
    await page.fill('#username', username);
    await page.fill('#password', password);
    await page.click('button[type="submit"]');
    
    // Should be back on chats page
    await expect(page).toHaveURL(/.*\/chat/);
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
    
    await expect(page).toHaveURL(/.*\/chat/);
    
    // Logout
    await page.click('a[href="/logout"]');
    await expect(page).toHaveURL(/.*\/login/);
    
    // Try to access protected page
    await page.goto('/chat');
    
    // Should redirect back to login
    await expect(page).toHaveURL(/.*\/login/);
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