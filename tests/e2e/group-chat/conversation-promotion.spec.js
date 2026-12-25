import { test, expect } from '@playwright/test';
import { registerUser, loginUser, logoutUser, generateTestUser, createChatWith, openChat, sendMessage, expectMessageVisible, newUserContext } from '../../helpers/e2e/actions.js';

test.describe('Direct chat promotion and group demotion', () => {
  const users = ['palice', 'pbob', 'pcarol'].map(generateTestUser);
  const [alice, bob, carol] = users;
  let chatId;

  test.beforeAll(async ({ browser }) => {
    const page = await browser.newPage();
    for (const u of users) { await registerUser(page, u); await logoutUser(page); }
    await page.close();
  });

  test('the creator promotes a direct chat; the newcomer does not see the DM', async ({ browser, page }) => {
    await loginUser(page, alice);
    chatId = await createChatWith(page, [bob.username]);
    await expect(page.locator('#chat-name')).toHaveAttribute('data-is-group', '0');
    await sendMessage(page, 'Private between Alice and Bob');
    await page.click('#manage-users-btn');
    await expect(page.locator('#promotion-hint')).toBeVisible();
    await page.fill('#add-member-input', carol.username);
    await page.click('#add-member-btn');
    await expect(page.locator(`#current-members-list [data-member="${carol.username}"]`)).toBeVisible();
    await page.click('#close-manage-users-btn');
    await expect(page.locator('#chat-name')).toHaveAttribute('data-is-group', '1');
    await expect(page.locator('#chat-header-participants')).toHaveText('3 members');
    await sendMessage(page, 'Welcome Carol');

    const { ctx, page: carolPage } = await newUserContext(browser, carol);
    await openChat(carolPage, chatId);
    await expectMessageVisible(carolPage, 'Welcome Carol');
    await expect(carolPage.locator('#history-boundary-notice')).toBeVisible();
    await expect(carolPage.locator('.message-item:has-text("Private between Alice and Bob")')).toHaveCount(0);
    await ctx.close();
  });

  test('the non-creator peer cannot manage membership', async ({ page }) => {
    await loginUser(page, bob);
    await openChat(page, chatId);
    await page.click('#manage-users-btn');
    await expect(page.locator('#add-member-input')).toHaveCount(0);
  });

  test('the creator demotes the group back to a direct chat', async ({ page }) => {
    await loginUser(page, alice);
    await openChat(page, chatId);
    page.once('dialog', d => d.accept());
    await page.click('#manage-users-btn');
    await page.click(`#current-members-list [data-member="${carol.username}"] .remove-member-btn`);
    await expect(page.locator(`#current-members-list [data-member="${carol.username}"]`)).toHaveCount(0);
    await page.click('#close-manage-users-btn');
    await expect(page.locator('#chat-name')).toHaveAttribute('data-is-group', '0');
    await expect(page.locator('#chat-name')).toHaveText(bob.username);
    await sendMessage(page, 'Back to just us');
  });

  test('the remaining peer sees a direct chat with its full history', async ({ page }) => {
    await loginUser(page, bob);
    await openChat(page, chatId);
    await expect(page.locator('#chat-name')).toHaveAttribute('data-is-group', '0');
    for (const t of ['Private between Alice and Bob', 'Welcome Carol', 'Back to just us']) await expectMessageVisible(page, t);
  });
});