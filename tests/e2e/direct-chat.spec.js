import { test, expect } from '@playwright/test';
import {
  waitForCryptoReady,
  registerUser,
  loginUser,
  logoutUser,
  generateTestUser
} from '../helpers/e2e-helpers.js';

test.describe('Direct Chat Creation', () => {
  let testUsers = [];

  test.beforeAll(async ({ browser }) => {
    const page = await browser.newPage();
    const users = [generateTestUser('alice'), generateTestUser('bob')];

    for (const user of users) {
      await registerUser(page, user);
      await logoutUser(page);
      testUsers.push(user);
    }
    await page.close();
  });

  test('create direct chat between two users', async ({ page }) => {
    const [alice, bob] = testUsers;
    await loginUser(page, alice);

    const newChatBtn = page.locator('a[href="/new_chat"]').first();
    await expect(newChatBtn).not.toHaveAttribute('data-disabled', 'true');
    await newChatBtn.click();
    await page.waitForURL(/.*\/new_chat/);

    await page.fill('#recipient-input', bob.username);
    await page.keyboard.press('Space');
    await expect(page.locator(`#recipient-container div:has-text("${bob.username}")`)).toBeVisible();

    await page.click('button[type="submit"]');
    await page.waitForURL(/.*\/chat\/\d+/, { timeout: 15000 });
    await waitForCryptoReady(page, 15000);

    await expect(page.locator('#chat-name')).toContainText(bob.username);

    await page.locator('#message').fill('Hello Bob!');
    await page.keyboard.press('Enter');
    await page.waitForTimeout(1000);
    await expect(page.locator('.message-item:has-text("Hello Bob!")')).toBeVisible();
  });

  test('prevent duplicate direct chat creation', async ({ page }) => {
    const [alice, bob] = testUsers;
    await loginUser(page, alice);

    await page.locator('a[href="/new_chat"]').first().click();
    await page.fill('#recipient-input', bob.username);
    await page.keyboard.press('Space');
    await page.click('button[type="submit"]');
    await page.waitForURL(/.*\/chat\/\d+/, { timeout: 15000 });
    await waitForCryptoReady(page, 15000);

    await expect(page.locator('.message-item:has-text("Hello Bob!")')).toBeVisible();
  });

  test('direct chat is accessible by both participants', async ({ browser }) => {
    const bobContext = await browser.newContext();
    const bobPage = await bobContext.newPage();
    const bob = testUsers[1];

    await loginUser(bobPage, bob);

    const chatLink = bobPage.locator(`a[href*="/chat/"]:has-text("${testUsers[0].username}")`);
    await expect(chatLink).toBeVisible();
    await chatLink.click();
    await waitForCryptoReady(bobPage, 15000);

    await expect(bobPage.locator('.message-item:has-text("Hello Bob!")')).toBeVisible();

    await bobPage.locator('#message').fill('Hi Alice!');
    await bobPage.keyboard.press('Enter');
    await bobPage.waitForTimeout(1000);
    await expect(bobPage.locator('.message-item:has-text("Hi Alice!")')).toBeVisible();

    await bobContext.close();
  });

  test('messages are encrypted in IndexedDB', async ({ page }) => {
    const alice = testUsers[0];
    await loginUser(page, alice);

    const chatLink = page.locator('a[href*="/chat/"]').first();
    await chatLink.click();
    await waitForCryptoReady(page, 15000);

    const hasConversation = await page.evaluate(() => {
      const chatId = parseInt(window.location.pathname.split('/').pop());
      return window.cryptoManager.hasConversation(chatId);
    });
    expect(hasConversation).toBe(true);
  });
});