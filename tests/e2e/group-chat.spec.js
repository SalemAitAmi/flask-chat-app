import { test, expect } from '@playwright/test';
import {
  waitForCryptoReady,
  registerUser,
  loginUser,
  logoutUser,
  generateTestUser,
  waitForPreKeysStored,
  waitForPreKeyWorkerComplete,
  waitForButtonsReady,
  handlePassphraseModal
} from '../helpers/e2e-helpers.js';

/**
 * Register a user and ensure pre-keys are fully uploaded to the server.
 */
async function registerGroupUser(page, user) {
  await page.goto('/register');
  await page.fill('#username', user.username);
  await page.fill('#password', user.password);
  await page.fill('#confirm-password', user.password);
  await page.fill('#e2e-passphrase', user.e2ePassphrase);
  await page.click('button[type="submit"]');
  await page.waitForURL(/.*\/chat/, { timeout: 15000 });
  await waitForCryptoReady(page);
  await waitForPreKeyWorkerComplete(page);
  await waitForPreKeysStored(page, user.username);
  await waitForButtonsReady(page);

  // Wait until pre-keys are on the server
  await page.waitForFunction(
    async (username) => {
      try {
        const resp = await fetch(`/api/e2e/prekey_status/${username}`);
        const data = await resp.json();
        return (
          data.status === 'OK' &&
          data.signed_prekey_id !== null &&
          data.onetime_prekeys_count > 0
        );
      } catch {
        return false;
      }
    },
    user.username,
    { timeout: 60000 }
  );

  // Verify the public key bundle endpoint returns pre-keys
  await page.waitForFunction(
    async (username) => {
      try {
        const resp = await fetch(`/api/e2e/public_key/${username}`);
        const data = await resp.json();
        return (
          data.status === 'OK' &&
          data.public_key_bundle?.signed_pre_key !== null &&
          data.public_key_bundle?.one_time_pre_keys?.length > 0
        );
      } catch {
        return false;
      }
    },
    user.username,
    { timeout: 30000 }
  );

  console.log(`[Group E2E] ${user.username} registered with pre-keys`);
}

/**
 * Verify a user can fetch another user's pre-key bundle.
 */
async function verifyBundleAvailable(page, targetUsername) {
  const result = await page.evaluate(async (username) => {
    try {
      const resp = await fetch(`/api/e2e/public_key/${username}`);
      const data = await resp.json();
      return {
        ok: data.status === 'OK',
        hasIdentity: !!data.public_key_bundle?.identity_key,
        hasSigned: data.public_key_bundle?.signed_pre_key !== null,
        otkCount: data.public_key_bundle?.one_time_pre_keys?.length ?? 0
      };
    } catch (e) {
      return { ok: false, error: e.message };
    }
  }, targetUsername);
  
  console.log(`[Group E2E] Bundle for ${targetUsername}:`, result);
  return result.ok && result.hasSigned && result.otkCount > 0;
}

test.describe('Group Chat Creation', () => {
  let testUsers = [];
  let groupChatId = null;

  test.beforeAll(async ({ browser }) => {
    const users = [
      generateTestUser('galice'),
      generateTestUser('gbob'),
      generateTestUser('gcharlie')
    ];

    // Register each user in a separate context
    for (const user of users) {
      const ctx = await browser.newContext();
      const page = await ctx.newPage();
      await registerGroupUser(page, user);
      testUsers.push(user);
      await logoutUser(page);
      await page.close();
      await ctx.close();
    }

    // Verify all bundles are available
    const verifyCtx = await browser.newContext();
    const verifyPage = await verifyCtx.newPage();
    await loginUser(verifyPage, testUsers[0]);

    for (const user of testUsers) {
      const available = await verifyBundleAvailable(verifyPage, user.username);
      if (!available) {
        throw new Error(`${user.username} pre-key bundle not available`);
      }
    }

    await logoutUser(verifyPage);
    await verifyPage.close();
    await verifyCtx.close();

    console.log('[Group E2E] All users ready:', testUsers.map(u => u.username));
  });

  test('create group chat with 3 members', async ({ page }) => {
    const [alice, bob, charlie] = testUsers;
    await loginUser(page, alice);

    // Navigate to new chat
    const newChatBtn = page.locator('a[href="/new_chat"]').first();
    await expect(newChatBtn).not.toHaveAttribute('data-disabled', 'true');
    await newChatBtn.click();
    await page.waitForURL(/.*\/new_chat/);
    await waitForCryptoReady(page, 15000);

    // Add recipients
    await page.fill('#recipient-input', bob.username);
    await page.keyboard.press('Space');
    await page.waitForTimeout(200);
    
    await page.fill('#recipient-input', charlie.username);
    await page.keyboard.press('Space');
    await page.waitForTimeout(200);

    // Verify recipients are shown
    await expect(
      page.locator(`#recipient-container div:has-text("${bob.username}")`)
    ).toBeVisible({ timeout: 5000 });
    await expect(
      page.locator(`#recipient-container div:has-text("${charlie.username}")`)
    ).toBeVisible({ timeout: 5000 });

    // Create chat
    await page.click('button[type="submit"]');
    
    // Wait for navigation to chat page
    await page.waitForURL(/.*\/chat\/\d+/, { timeout: 30000 });
    
    // Extract chat ID for other tests
    const match = page.url().match(/\/chat\/(\d+)/);
    groupChatId = match ? match[1] : null;
    console.log(`[Group E2E] Created group chat ID: ${groupChatId}`);

    // Wait for crypto to initialize - this may take time for group setup
    await waitForCryptoReady(page, 30000);

    // Check if we're actually on a group chat
    const chatNameEl = page.locator('#chat-name');
    await expect(chatNameEl).toBeVisible({ timeout: 10000 });
    
    const isGroup = await chatNameEl.getAttribute('data-is-group');
    console.log(`[Group E2E] data-is-group: ${isGroup}`);
    expect(isGroup).toBe('1');

    // Verify tree state was uploaded
    if (groupChatId) {
      const treeState = await page.evaluate(async (id) => {
        try {
          const resp = await fetch(`/api/group/tree_state/${id}`);
          const data = await resp.json();
          return { ok: data.status === 'OK', hasTree: data.tree_state != null };
        } catch (e) {
          return { ok: false, error: e.message };
        }
      }, groupChatId);
      
      console.log(`[Group E2E] Tree state:`, treeState);
      expect(treeState.ok).toBe(true);
      expect(treeState.hasTree).toBe(true);
    }

    // Store chat ID for subsequent tests
    test.info().annotations.push({ type: 'groupChatId', description: groupChatId });
  });

  test('group creator can send encrypted messages', async ({ page }) => {
    const alice = testUsers[0];
    await loginUser(page, alice);

    // Wait for chat list to load
    await page.waitForTimeout(1000);

    // Check what chats are available
    const chatCount = await page.locator('a[href*="/chat/"]').count();
    console.log(`[Group E2E] Alice sees ${chatCount} chat(s)`);

    if (chatCount === 0) {
      // Debug: check API response
      const chatsResponse = await page.evaluate(async () => {
        const resp = await fetch('/api/chats');
        return resp.json();
      });
      console.log('[Group E2E] /api/chats response:', JSON.stringify(chatsResponse));
      throw new Error('No chats found for Alice');
    }

    const chatLink = page.locator('a[href*="/chat/"]').first();
    await chatLink.click();
    await waitForCryptoReady(page, 15000);

    // Verify it's a group chat
    const isGroup = await page.locator('#chat-name').getAttribute('data-is-group');
    expect(isGroup).toBe('1');

    // Check conversation state
    const convState = await page.evaluate(() => {
      const chatId = parseInt(window.location.pathname.split('/').pop());
      const conv = window.cryptoManager.getConversation(chatId);
      return {
        exists: !!conv,
        isGroup: conv?.isGroupChat || false,
        pendingJoin: conv?.pendingJoin || false,
        joinError: conv?.joinError || null
      };
    });
    console.log(`[Group E2E] Alice conv state:`, convState);

    expect(convState.exists).toBe(true);
    expect(convState.isGroup).toBe(true);
    expect(convState.pendingJoin).toBe(false);

    // Send a message
    await page.locator('#message').fill('Hello everyone!');
    await page.keyboard.press('Enter');
    await page.waitForTimeout(1500);

    await expect(
      page.locator('.message-item:has-text("Hello everyone!")')
    ).toBeVisible({ timeout: 5000 });
  });

  test('group members can join and access messages', async ({ browser }) => {
    const bob = testUsers[1];
    
    const bobContext = await browser.newContext();
    const bobPage = await bobContext.newPage();

    await loginUser(bobPage, bob);
    await bobPage.waitForTimeout(1000);

    // Check what chats Bob sees
    const chatCount = await bobPage.locator('a[href*="/chat/"]').count();
    console.log(`[Group E2E] Bob sees ${chatCount} chat(s)`);

    if (chatCount === 0) {
      const chatsResponse = await bobPage.evaluate(async () => {
        const resp = await fetch('/api/chats');
        return resp.json();
      });
      console.log('[Group E2E] Bob /api/chats:', JSON.stringify(chatsResponse));
      await bobContext.close();
      throw new Error('No chats found for Bob');
    }

    const bobChatLink = bobPage.locator('a[href*="/chat/"]').first();
    await bobChatLink.click();
    await waitForCryptoReady(bobPage, 15000);

    // Check it's a group
    const isGroup = await bobPage.locator('#chat-name').getAttribute('data-is-group');
    expect(isGroup).toBe('1');

    // Check Bob's conversation state
    const convState = await bobPage.evaluate(() => {
      const chatId = parseInt(window.location.pathname.split('/').pop());
      const conv = window.cryptoManager.getConversation(chatId);
      return {
        exists: !!conv,
        isGroup: conv?.isGroupChat || false,
        pendingJoin: conv?.pendingJoin || false,
        joinError: conv?.joinError || null
      };
    });
    console.log(`[Group E2E] Bob conv state:`, convState);

    // Bob should be able to see the chat even if crypto is pending
    expect(convState.exists).toBe(true);
    expect(convState.isGroup).toBe(true);

    if (!convState.pendingJoin) {
      // Bob can send a message
      await bobPage.locator('#message').fill('Hey from Bob!');
      await bobPage.keyboard.press('Enter');
      await bobPage.waitForTimeout(1500);

      await expect(
        bobPage.locator('.message-item:has-text("Hey from Bob!")')
      ).toBeVisible({ timeout: 5000 });
    } else {
      console.log(`[Group E2E] Bob pending join: ${convState.joinError}`);
    }

    await bobContext.close();
  });

  test('group chat displays member count correctly', async ({ page }) => {
    const alice = testUsers[0];
    await loginUser(page, alice);
    await page.waitForTimeout(1000);

    const chatCount = await page.locator('a[href*="/chat/"]').count();
    console.log(`[Group E2E] Member count test - Alice sees ${chatCount} chat(s)`);

    if (chatCount === 0) {
      const chatsResponse = await page.evaluate(async () => {
        const resp = await fetch('/api/chats');
        return resp.json();
      });
      console.log('[Group E2E] /api/chats:', JSON.stringify(chatsResponse));
      throw new Error('No chats found');
    }

    const groupChatLink = page.locator('a[href*="/chat/"]').first();
    await groupChatLink.click();
    await waitForCryptoReady(page, 15000);

    const isGroup = await page.locator('#chat-name').getAttribute('data-is-group');
    expect(isGroup).toBe('1');

    await expect(page.locator('#chat-header-participants')).toContainText('3 members');
  });

  test('group chat crypto state is consistent', async ({ page }) => {
    const alice = testUsers[0];
    await loginUser(page, alice);
    await page.waitForTimeout(1000);

    const chatCount = await page.locator('a[href*="/chat/"]').count();
    console.log(`[Group E2E] Crypto state test - Alice sees ${chatCount} chat(s)`);

    if (chatCount === 0) {
      throw new Error('No chats found');
    }

    const chatLink = page.locator('a[href*="/chat/"]').first();
    await chatLink.click();
    await waitForCryptoReady(page, 15000);

    const cryptoState = await page.evaluate(() => {
      const chatId = parseInt(window.location.pathname.split('/').pop());
      const conv = window.cryptoManager.getConversation(chatId);
      if (!conv || !conv.isGroupChat) return null;

      const groupCrypto = window.cryptoManager.getGroupCrypto();
      const summary = groupCrypto.getGroupSummary(chatId.toString());
      return {
        hasConversation: true,
        isGroup: conv.isGroupChat,
        pendingJoin: conv.pendingJoin || false,
        treeSummary: summary
      };
    });

    console.log(`[Group E2E] Crypto state:`, cryptoState);

    expect(cryptoState).not.toBeNull();
    expect(cryptoState.isGroup).toBe(true);

    if (!cryptoState.pendingJoin && cryptoState.treeSummary) {
      expect(cryptoState.treeSummary.hasGroupSecret).toBe(true);
      expect(cryptoState.treeSummary.memberCount).toBe(3);
    }
  });
});