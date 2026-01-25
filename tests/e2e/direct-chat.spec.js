import { test, expect } from '@playwright/test';

test.describe('Direct Chat Creation', () => {
  let testUsers = [];

  test.beforeAll(async ({ browser }) => {
    const page = await browser.newPage();

    const users = [
      { username: `alice_${Date.now()}`, password: 'alice123', e2ePassphrase: 'alicepass123' },
      { username: `bob_${Date.now()}`, password: 'bob123', e2ePassphrase: 'bobpass123' }
    ];

    for (const user of users) {
      await page.goto('/register');
      await page.fill('#username', user.username);
      await page.fill('#password', user.password);
      await page.fill('#confirm-password', user.password);
      await page.fill('#e2e-passphrase', user.e2ePassphrase);
      await page.click('button[type="submit"]');
      await page.waitForURL(/.*\/chat/, { timeout: 15000 });

      await page.waitForFunction(() => {
        return window.cryptoManager && window.cryptoManager.isInitialized();
      }, { timeout: 30000 });

      await page.click('a[href="/logout"]');
      testUsers.push(user);
    }

    await page.close();
  });

  test('create direct chat between two users', async ({ page }) => {
    const alice = testUsers[0];
    const bob = testUsers[1];

    await page.goto('/login');
    await page.fill('#username', alice.username);
    await page.fill('#password', alice.password);
    await page.click('button[type="submit"]');
    await page.waitForURL(/.*\/chat/, { timeout: 15000 });

    // Handle passphrase modal
    const modal = page.locator('#passphrase-modal');
    if (await modal.isVisible({ timeout: 2000 }).catch(() => false)) {
      await page.fill('#passphrase-input', alice.e2ePassphrase);
      await page.click('#passphrase-ok');
      await page.waitForTimeout(500);
    }

    await page.waitForFunction(() => {
      return window.cryptoManager && window.cryptoManager.isInitialized();
    }, { timeout: 30000 });

    // Click New Chat
    const newChatBtn = page.locator('a[href="/new_chat"]').first();
    await expect(newChatBtn).not.toHaveAttribute('data-disabled', 'true');
    await newChatBtn.click();
    await page.waitForURL(/.*\/new_chat/);

    // Add Bob as recipient
    await page.fill('#recipient-input', bob.username);
    await page.keyboard.press('Space');

    // Verify recipient chip
    const recipientChip = page.locator(`#recipient-container div:has-text("${bob.username}")`);
    await expect(recipientChip).toBeVisible();

    // Create chat
    await page.click('button[type="submit"]');
    await page.waitForURL(/.*\/chat\/\d+/, { timeout: 15000 });

    await page.waitForFunction(() => {
      return window.cryptoManager && window.cryptoManager.isInitialized();
    }, { timeout: 15000 });

    // Verify chat header shows Bob's name
    const chatHeader = page.locator('#chat-name');
    await expect(chatHeader).toContainText(bob.username);

    // Send a test message
    const messageInput = page.locator('#message');
    await messageInput.fill('Hello Bob!');
    await page.keyboard.press('Enter');

    await page.waitForTimeout(1000);
    const messageElement = page.locator('.message-item:has-text("Hello Bob!")');
    await expect(messageElement).toBeVisible();
  });

  test('prevent duplicate direct chat creation', async ({ page }) => {
    const alice = testUsers[0];
    const bob = testUsers[1];

    await page.goto('/login');
    await page.fill('#username', alice.username);
    await page.fill('#password', alice.password);
    await page.click('button[type="submit"]');
    await page.waitForURL(/.*\/chat/, { timeout: 15000 });

    const modal = page.locator('#passphrase-modal');
    if (await modal.isVisible({ timeout: 2000 }).catch(() => false)) {
      await page.fill('#passphrase-input', alice.e2ePassphrase);
      await page.click('#passphrase-ok');
      await page.waitForTimeout(500);
    }

    await page.waitForFunction(() => {
      return window.cryptoManager && window.cryptoManager.isInitialized();
    }, { timeout: 30000 });

    await page.locator('a[href="/new_chat"]').first().click();
    await page.fill('#recipient-input', bob.username);
    await page.keyboard.press('Space');
    await page.click('button[type="submit"]');

    await page.waitForURL(/.*\/chat\/\d+/, { timeout: 15000 });

    await page.waitForFunction(() => {
      return window.cryptoManager && window.cryptoManager.isInitialized();
    }, { timeout: 15000 });

    // Should redirect to existing chat with previous message
    const previousMessage = page.locator('.message-item:has-text("Hello Bob!")');
    await expect(previousMessage).toBeVisible();
  });

  test('direct chat is accessible by both participants', async ({ browser }) => {
    const bobContext = await browser.newContext();
    const bobPage = await bobContext.newPage();
    const bob = testUsers[1];

    await bobPage.goto('/login');
    await bobPage.fill('#username', bob.username);
    await bobPage.fill('#password', bob.password);
    await bobPage.click('button[type="submit"]');
    await bobPage.waitForURL(/.*\/chat/, { timeout: 15000 });

    const modal = bobPage.locator('#passphrase-modal');
    if (await modal.isVisible({ timeout: 2000 }).catch(() => false)) {
      await bobPage.fill('#passphrase-input', bob.e2ePassphrase);
      await bobPage.click('#passphrase-ok');
      await bobPage.waitForTimeout(500);
    }

    await bobPage.waitForFunction(() => {
      return window.cryptoManager && window.cryptoManager.isInitialized();
    }, { timeout: 30000 });

    // Bob should see chat with Alice
    const chatLink = bobPage.locator(`a[href*="/chat/"]:has-text("${testUsers[0].username}")`);
    await expect(chatLink).toBeVisible();
    await chatLink.click();

    await bobPage.waitForFunction(() => {
      return window.cryptoManager && window.cryptoManager.isInitialized();
    }, { timeout: 15000 });

    // Bob should see Alice's message
    const aliceMessage = bobPage.locator('.message-item:has-text("Hello Bob!")');
    await expect(aliceMessage).toBeVisible();

    // Bob sends a reply
    const messageInput = bobPage.locator('#message');
    await messageInput.fill('Hi Alice!');
    await bobPage.keyboard.press('Enter');

    await bobPage.waitForTimeout(1000);
    const bobMessage = bobPage.locator('.message-item:has-text("Hi Alice!")');
    await expect(bobMessage).toBeVisible();

    await bobContext.close();
  });
});