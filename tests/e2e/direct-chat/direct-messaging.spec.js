import { test, expect } from '@playwright/test';
import { registerUser, loginUser, logoutUser, generateTestUser, createChatWith, openChat, sendMessage, expectMessageVisible, newUserContext } from '../../helpers/e2e/actions.js';

test.describe('Direct chat', () => {
  const alice = generateTestUser('alice');
  const bob = generateTestUser('bob');
  let chatId;

  test.beforeAll(async ({ browser }) => {
    const page = await browser.newPage();
    for (const u of [alice, bob]) { await registerUser(page, u); await logoutUser(page); }
    await page.close();
  });

  test('alice creates a direct chat and sends a message', async ({ page }) => {
    await loginUser(page, alice);
    chatId = await createChatWith(page, [bob.username]);
    await expect(page.locator('#chat-name')).toHaveText(bob.username);
    await expect(page.locator('#chat-name')).toHaveAttribute('data-is-group', '0');
    await sendMessage(page, 'Hello Bob!');
  });

  test('creating the same direct chat again reuses it', async ({ page }) => {
    await loginUser(page, alice);
    const again = await createChatWith(page, [bob.username]);
    expect(again).toBe(chatId);
    await expectMessageVisible(page, 'Hello Bob!');
  });

  test('bob reads the history and replies; alice receives it live', async ({ browser, page }) => {
    await loginUser(page, alice);
    await openChat(page, chatId);
    const { ctx, page: bobPage } = await newUserContext(browser, bob);
    await openChat(bobPage, chatId);
    await expectMessageVisible(bobPage, 'Hello Bob!');
    await sendMessage(bobPage, 'Hi Alice!');
    await expectMessageVisible(page, 'Hi Alice!');
    await ctx.close();
  });

  test('the chat list shows a decrypted preview', async ({ page }) => {
    await loginUser(page, bob);
    await expect(page.locator(`a[data-chat-id="${chatId}"]`)).toContainText('Hi Alice!');
  });
});