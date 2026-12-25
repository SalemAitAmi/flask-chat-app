import { test, expect } from '@playwright/test';
import { registerUser, loginUser, logoutUser, generateTestUser, createChatWith, openChat, sendMessage, expectMessageVisible, newUserContext } from '../../helpers/e2e/actions.js';

test.describe('Group membership (creator-managed)', () => {
  const users = ['malice', 'mbob', 'mcharlie', 'mdave'].map(generateTestUser);
  const [alice, bob, charlie, dave] = users;
  let chatId;

  test.beforeAll(async ({ browser }) => {
    const page = await browser.newPage();
    for (const u of users) { await registerUser(page, u); await logoutUser(page); }
    await page.close();
  });

  test('setup: 3-member group with history', async ({ page }) => {
    await loginUser(page, alice);
    chatId = await createChatWith(page, [bob.username, charlie.username]);
    await sendMessage(page, 'Before Dave joined');
  });

  test('the creator adds a member who can read the group history', async ({ browser, page }) => {
    await loginUser(page, alice);
    await openChat(page, chatId);
    await page.click('#manage-users-btn');
    await page.fill('#add-member-input', dave.username);
    await page.click('#add-member-btn');
    await expect(page.locator(`#current-members-list [data-member="${dave.username}"]`)).toBeVisible();
    await page.click('#close-manage-users-btn');
    await expect(page.locator('#chat-header-participants')).toHaveText('4 members');

    const { ctx, page: davePage } = await newUserContext(browser, dave);
    await openChat(davePage, chatId);
    await expectMessageVisible(davePage, 'Before Dave joined');
    await sendMessage(davePage, 'Dave can read and write');
    await expectMessageVisible(page, 'Dave can read and write');
    await ctx.close();
  });

  test('non-creators see a read-only member list', async ({ page }) => {
    await loginUser(page, bob);
    await openChat(page, chatId);
    await page.click('#manage-users-btn');
    await expect(page.locator('#members-readonly-note')).toContainText(alice.username);
    await expect(page.locator('#add-member-input')).toHaveCount(0);
    await expect(page.locator('.remove-member-btn')).toHaveCount(0);
  });

  test('the creator removes a member, who is evicted from new epochs and the room', async ({ browser, page }) => {
    const { ctx, page: charliePage } = await newUserContext(browser, charlie);
    await openChat(charliePage, chatId);
    await loginUser(page, alice);
    await openChat(page, chatId);
    page.once('dialog', d => d.accept());
    await page.click('#manage-users-btn');
    await page.click(`#current-members-list [data-member="${charlie.username}"] .remove-member-btn`);
    await expect(page.locator(`#current-members-list [data-member="${charlie.username}"]`)).toHaveCount(0);
    await page.click('#close-manage-users-btn');
    await expect(page.locator('#chat-header-participants')).toHaveText('3 members');

    await expect(charliePage.locator('#chat-banner')).toContainText(/removed|no longer a member/);
    await sendMessage(page, 'Charlie must not see this');
    await expect(charliePage.locator('.message-item:has-text("Charlie must not see this")')).toHaveCount(0);
    expect(await charliePage.evaluate(async (id) => (await fetch(`/api/chat/${id}`)).status, chatId)).toBe(403);
    await ctx.close();
  });

  test('remaining members stay in sync after the change', async ({ page }) => {
    await loginUser(page, bob);
    await openChat(page, chatId);
    await expectMessageVisible(page, 'Charlie must not see this');
    await sendMessage(page, 'Bob still here');
    const s = await page.evaluate((id) => window.cryptoStatus.getGroupSummary(id), chatId);
    expect(s.members.sort()).toEqual([alice.username, bob.username, dave.username].sort());
  });
});