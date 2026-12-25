import { test, expect } from '@playwright/test';
import { registerUser, loginUser, logoutUser, generateTestUser, createChatWith, openChat, sendMessage, expectMessageVisible, newUserContext } from '../../helpers/e2e/actions.js';

test.describe('Group creation and messaging', () => {
  const users = ['galice', 'gbob', 'gcharlie'].map(generateTestUser);
  const [alice, bob, charlie] = users;
  let chatId;

  test.beforeAll(async ({ browser }) => {
    const page = await browser.newPage();
    for (const u of users) { await registerUser(page, u); await logoutUser(page); }
    await page.close();
  });

  test('creator builds epoch 0 with everyone offline', async ({ page }) => {
    await loginUser(page, alice);
    chatId = await createChatWith(page, [bob.username, charlie.username]);
    await expect(page.locator('#chat-name')).toHaveAttribute('data-is-group', '1');
    await expect(page.locator('#chat-name')).toHaveAttribute('data-creator', alice.username);
    await expect(page.locator('#chat-header-participants')).toHaveText('3 members');
    const epochs = await page.evaluate(async (id) => (await fetch(`/api/chat/${id}/epochs`)).json(), chatId);
    expect(epochs.epochs.map(e => e.type)).toEqual(['create']);
    await sendMessage(page, 'Hello everyone!');
  });

  test('a member joins by replaying the log, refreshes its leaf and can talk', async ({ page }) => {
    await loginUser(page, bob);
    await openChat(page, chatId);
    await expectMessageVisible(page, 'Hello everyone!');
    const state = await page.evaluate((id) => window.cryptoStatus.getConversation(id), chatId);
    expect(state.status).toBe('ready');
    expect(state.needsLeafRefresh).toBe(false);
    expect(state.epoch).toBeGreaterThanOrEqual(1);
    await sendMessage(page, 'Hey from Bob!');
  });

  test('live delivery across members after epoch changes', async ({ browser, page }) => {
    await loginUser(page, alice);
    await openChat(page, chatId);
    const { ctx, page: charliePage } = await newUserContext(browser, charlie);
    await openChat(charliePage, chatId);
    await expectMessageVisible(charliePage, 'Hey from Bob!');
    await sendMessage(charliePage, 'Charlie here');
    await expectMessageVisible(page, 'Charlie here');
    await sendMessage(page, 'Alice again');
    await expectMessageVisible(charliePage, 'Alice again');
    await ctx.close();
  });

  test('crypto summary is consistent and exposes no secrets', async ({ page }) => {
    await loginUser(page, alice);
    await openChat(page, chatId);
    const s = await page.evaluate((id) => window.cryptoStatus.getGroupSummary(id), chatId);
    expect(s.status).toBe('ready');
    expect(s.owner).toBe(alice.username);
    expect(s.members.sort()).toEqual(users.map(u => u.username).sort());
    expect(s.knownEpochs[0]).toBe(0);
    expect(JSON.stringify(s)).not.toMatch(/privateKey|epochSecret/);
    expect(await page.evaluate(() => typeof window.cryptoManager)).toBe('undefined');
  });
});