import { test, expect } from '@playwright/test';

test.describe('Group Chat Creation', () => {
  let testUsers = [];

  test.beforeAll(async ({ browser }) => {
    const page = await browser.newPage();

    const users = [
      { username: `group_alice_${Date.now()}`, password: 'alice123', e2ePassphrase: 'alicepass123' },
      { username: `group_bob_${Date.now()}`, password: 'bob123', e2ePassphrase: 'bobpass123' },
      { username: `group_charlie_${Date.now()}`, password: 'charlie123', e2ePassphrase: 'charliepass123' }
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

  test('create group chat with 3 members', async ({ page }) => {
    const alice = testUsers[0];
    const bob = testUsers[1];
    const charlie = testUsers[2];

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

    const newChatBtn = page.locator('a[href="/new_chat"]').first();
    await expect(newChatBtn).not.toHaveAttribute('data-disabled', 'true');
    await newChatBtn.click();
    await page.waitForURL(/.*\/new_chat/);

    await page.waitForFunction(() => {
      return window.cryptoManager && window.cryptoManager.isInitialized();
    }, { timeout: 15000 });

    // Add Bob and Charlie
    await page.fill('#recipient-input', bob.username);
    await page.keyboard.press('Space');
    await page.fill('#recipient-input', charlie.username);
    await page.keyboard.press('Space');

    const bobChip = page.locator(`#recipient-container div:has-text("${bob.username}")`);
    const charlieChip = page.locator(`#recipient-container div:has-text("${charlie.username}")`);
    await expect(bobChip).toBeVisible();
    await expect(charlieChip).toBeVisible();

    // Verify hint
    const hint = page.locator('#recipient-hint');
    await expect(hint).toContainText('Creating group chat with 2 recipients');

    await page.click('button[type="submit"]');
    await page.waitForURL(/.*\/chat\/\d+/, { timeout: 15000 });

    await page.waitForFunction(() => {
      return window.cryptoManager && window.cryptoManager.isInitialized();
    }, { timeout: 15000 });

    // Verify group chat
    const chatNameElement = page.locator('#chat-name');
    const isGroup = await chatNameElement.getAttribute('data-is-group');
    expect(isGroup).toBe('1');

    const memberCount = page.locator('#chat-header-participants');
    await expect(memberCount).toContainText('members');
  });

  test('group members can access and send messages', async ({ browser }) => {
    // Login as Alice and send a message first
    const aliceContext = await browser.newContext();
    const alicePage = await aliceContext.newPage();
    const alice = testUsers[0];

    await alicePage.goto('/login');
    await alicePage.fill('#username', alice.username);
    await alicePage.fill('#password', alice.password);
    await alicePage.click('button[type="submit"]');
    await alicePage.waitForURL(/.*\/chat/, { timeout: 15000 });

    const aliceModal = alicePage.locator('#passphrase-modal');
    if (await aliceModal.isVisible({ timeout: 2000 }).catch(() => false)) {
      await alicePage.fill('#passphrase-input', alice.e2ePassphrase);
      await alicePage.click('#passphrase-ok');
      await alicePage.waitForTimeout(500);
    }

    await alicePage.waitForFunction(() => {
      return window.cryptoManager && window.cryptoManager.isInitialized();
    }, { timeout: 30000 });

    // Navigate to the group chat
    const aliceChatLink = alicePage.locator('a[href*="/chat/"]').first();
    await aliceChatLink.click();

    await alicePage.waitForFunction(() => {
      return window.cryptoManager && window.cryptoManager.isInitialized();
    }, { timeout: 15000 });

    // Alice sends a message
    const aliceInput = alicePage.locator('#message');
    await aliceInput.fill('Hello everyone!');
    await alicePage.keyboard.press('Enter');
    await alicePage.waitForTimeout(1000);

    await aliceContext.close();

    // Now test with Bob
    const bobContext = await browser.newContext();
    const bobPage = await bobContext.newPage();
    const bob = testUsers[1];

    await bobPage.goto('/login');
    await bobPage.fill('#username', bob.username);
    await bobPage.fill('#password', bob.password);
    await bobPage.click('button[type="submit"]');
    await bobPage.waitForURL(/.*\/chat/, { timeout: 15000 });

    const bobModal = bobPage.locator('#passphrase-modal');
    if (await bobModal.isVisible({ timeout: 2000 }).catch(() => false)) {
      await bobPage.fill('#passphrase-input', bob.e2ePassphrase);
      await bobPage.click('#passphrase-ok');
      await bobPage.waitForTimeout(500);
    }

    await bobPage.waitForFunction(() => {
      return window.cryptoManager && window.cryptoManager.isInitialized();
    }, { timeout: 30000 });

    const bobChatLink = bobPage.locator('a[href*="/chat/"]').first();
    await expect(bobChatLink).toBeVisible();
    await bobChatLink.click();

    await bobPage.waitForFunction(() => {
      return window.cryptoManager && window.cryptoManager.isInitialized();
    }, { timeout: 15000 });

    // Verify group chat
    const chatNameElement = bobPage.locator('#chat-name');
    const isGroup = await chatNameElement.getAttribute('data-is-group');
    expect(isGroup).toBe('1');

    // Bob sends a message
    const bobInput = bobPage.locator('#message');
    await bobInput.fill('Hey from Bob!');
    await bobPage.keyboard.press('Enter');
    await bobPage.waitForTimeout(1000);

    const bobMessage = bobPage.locator('.message-item:has-text("Hey from Bob!")');
    await expect(bobMessage).toBeVisible();

    await bobContext.close();
  });

  test('group chat displays member count correctly', async ({ page }) => {
    const alice = testUsers[0];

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

    const groupChatLink = page.locator('a[href*="/chat/"]').first();
    await groupChatLink.click();

    await page.waitForFunction(() => {
      return window.cryptoManager && window.cryptoManager.isInitialized();
    }, { timeout: 15000 });

    const chatNameElement = page.locator('#chat-name');
    const isGroup = await chatNameElement.getAttribute('data-is-group');
    expect(isGroup).toBe('1');

    // Member count should show "3 members"
    const memberCount = page.locator('#chat-header-participants');
    await expect(memberCount).toContainText('3 members');
  });
});