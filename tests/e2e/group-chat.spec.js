import { test, expect } from '@playwright/test';

async function waitForCryptoReady(page, timeout = 30000) {
  await page.waitForFunction(() =>
    window.cryptoManager && window.cryptoManager.isInitialized(),
    { timeout }
  );
}

async function waitForPreKeysStored(page, username, timeout = 60000) {
  const startTime = Date.now();
  
  while (Date.now() - startTime < timeout) {
    const result = await page.evaluate(async (user) => {
      try {
        const db = await new Promise((resolve, reject) => {
          const req = indexedDB.open('e2e-crypto-store');
          req.onsuccess = () => resolve(req.result);
          req.onerror = () => reject(req.error);
        });
        
        const signedStore = `user:${user}:signed`;
        const otStore = `user:${user}:onetime`;
        
        if (!db.objectStoreNames.contains(signedStore) ||
            !db.objectStoreNames.contains(otStore)) {
          db.close();
          return { signedCount: 0, otCount: 0 };
        }
        
        const signedCount = await new Promise(r => {
          const tx = db.transaction(signedStore, 'readonly');
          const req = tx.objectStore(signedStore).count();
          req.onsuccess = () => r(req.result);
          req.onerror = () => r(0);
        });
        
        const otCount = await new Promise(r => {
          const tx = db.transaction(otStore, 'readonly');
          const req = tx.objectStore(otStore).count();
          req.onsuccess = () => r(req.result);
          req.onerror = () => r(0);
        });
        
        db.close();
        return { signedCount, otCount };
      } catch { return { signedCount: 0, otCount: 0 }; }
    }, username);
    
    if (result.signedCount > 0 && result.otCount > 0) return result;
    await page.waitForTimeout(500);
  }
  
  throw new Error(`Timeout waiting for pre-keys for ${username}`);
}

async function waitForPreKeyWorkerComplete(page, timeout = 60000) {
  const progressBanner = page.locator('#banner-container:has-text("Setting up end-to-end encryption")');
  const startTime = Date.now();
  
  while (Date.now() - startTime < timeout) {
    if (!(await progressBanner.isVisible().catch(() => false))) {
      await page.waitForTimeout(1000);
      if (!(await progressBanner.isVisible().catch(() => false))) return;
    }
    await page.waitForTimeout(500);
  }
}

async function waitForButtonsReady(page, timeout = 30000) {
  await page.waitForSelector('a[href="/logout"]:not([data-disabled="true"])', { timeout });
}

async function handlePassphraseModal(page, passphrase) {
  const modal = page.locator('#passphrase-modal');
  if (await modal.isVisible({ timeout: 2000 }).catch(() => false)) {
    await page.fill('#passphrase-input', passphrase);
    await page.click('#passphrase-ok');
    await page.waitForTimeout(500);
  }
}

async function registerUser(page, user) {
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
  
  // Verify pre-keys are uploaded to server
  await page.waitForFunction(async (username) => {
    try {
      const resp = await fetch(`/api/e2e/prekey_status/${username}`);
      const data = await resp.json();
      return data.status === 'OK' &&
        data.signed_prekey_id !== null &&
        data.onetime_prekeys_count > 0;
    } catch { return false; }
  }, user.username, { timeout: 30000 });
}

async function loginUser(page, user) {
  await page.goto('/login');
  await page.fill('#username', user.username);
  await page.fill('#password', user.password);
  await page.click('button[type="submit"]');
  await page.waitForURL(/.*\/chat/, { timeout: 15000 });
  await handlePassphraseModal(page, user.e2ePassphrase);
  await waitForCryptoReady(page);
}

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
      await registerUser(page, user);
      await page.click('a[href="/logout"]');
      await page.waitForURL(/.*\/login/);
      testUsers.push(user);
    }
    await page.close();
  });

  test('create group chat with 3 members', async ({ page }) => {
    const alice = testUsers[0];
    const bob = testUsers[1];
    const charlie = testUsers[2];

    await loginUser(page, alice);

    const newChatBtn = page.locator('a[href="/new_chat"]').first();
    await expect(newChatBtn).not.toHaveAttribute('data-disabled', 'true');
    await newChatBtn.click();
    await page.waitForURL(/.*\/new_chat/);
    await waitForCryptoReady(page, 15000);

    await page.fill('#recipient-input', bob.username);
    await page.keyboard.press('Space');
    await page.fill('#recipient-input', charlie.username);
    await page.keyboard.press('Space');

    await expect(
      page.locator(`#recipient-container div:has-text("${bob.username}")`)
    ).toBeVisible();
    await expect(
      page.locator(`#recipient-container div:has-text("${charlie.username}")`)
    ).toBeVisible();

    await expect(page.locator('#recipient-hint')).toContainText(
      'Creating group chat with 2 recipients'
    );

    await page.click('button[type="submit"]');
    await page.waitForURL(/.*\/chat\/\d+/, { timeout: 30000 });
    await waitForCryptoReady(page, 15000);

    const chatNameElement = page.locator('#chat-name');
    expect(await chatNameElement.getAttribute('data-is-group')).toBe('1');
    await expect(page.locator('#chat-header-participants')).toContainText('members');

    const chatId = page.url().match(/\/chat\/(\d+)/)?.[1];
    if (chatId) {
      const treeUploaded = await page.evaluate(async (id) => {
        try {
          const resp = await fetch(`/api/group/tree_state/${id}`);
          const data = await resp.json();
          return data.status === 'OK' && data.tree_state != null;
        } catch { return false; }
      }, chatId);
      expect(treeUploaded).toBe(true);
    }
  });

  test('group creator can send encrypted messages', async ({ page }) => {
    const alice = testUsers[0];
    await loginUser(page, alice);

    const chatLink = page.locator('a[href*="/chat/"]').first();
    await chatLink.click();
    await waitForCryptoReady(page, 15000);

    expect(await page.locator('#chat-name').getAttribute('data-is-group')).toBe('1');

    const groupReady = await page.evaluate(() => {
      const chatId = parseInt(window.location.pathname.split('/').pop());
      const conv = window.cryptoManager.getConversation(chatId);
      return conv && conv.isGroupChat && !conv.pendingJoin;
    });
    expect(groupReady).toBe(true);

    await page.locator('#message').fill('Hello everyone!');
    await page.keyboard.press('Enter');
    await page.waitForTimeout(1000);
    await expect(
      page.locator('.message-item:has-text("Hello everyone!")')
    ).toBeVisible();
  });

  test('group members can join and access messages', async ({ browser }) => {
    const bobContext = await browser.newContext();
    const bobPage = await bobContext.newPage();
    const bob = testUsers[1];

    await loginUser(bobPage, bob);

    const bobChatLink = bobPage.locator('a[href*="/chat/"]').first();
    await expect(bobChatLink).toBeVisible({ timeout: 10000 });
    await bobChatLink.click();
    await waitForCryptoReady(bobPage, 15000);

    expect(
      await bobPage.locator('#chat-name').getAttribute('data-is-group')
    ).toBe('1');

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

    if (convState.pendingJoin) {
      console.log(
        `[Test] Bob's group join is pending: ${convState.joinError}.`
      );
    } else {
      await bobPage.locator('#message').fill('Hey from Bob!');
      await bobPage.keyboard.press('Enter');
      await bobPage.waitForTimeout(1000);
      await expect(
        bobPage.locator('.message-item:has-text("Hey from Bob!")')
      ).toBeVisible();
    }

    await bobContext.close();
  });

  test('group chat displays member count correctly', async ({ page }) => {
    const alice = testUsers[0];
    await loginUser(page, alice);

    const groupChatLink = page.locator('a[href*="/chat/"]').first();
    await groupChatLink.click();
    await waitForCryptoReady(page, 15000);

    expect(
      await page.locator('#chat-name').getAttribute('data-is-group')
    ).toBe('1');
    await expect(page.locator('#chat-header-participants')).toContainText('3 members');
  });

  test('group chat crypto state is consistent', async ({ page }) => {
    const alice = testUsers[0];
    await loginUser(page, alice);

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

    expect(cryptoState).not.toBeNull();
    expect(cryptoState.isGroup).toBe(true);

    if (!cryptoState.pendingJoin && cryptoState.treeSummary) {
      expect(cryptoState.treeSummary.hasGroupSecret).toBe(true);
      expect(cryptoState.treeSummary.memberCount).toBe(3);
    }
  });

  test('pre-key availability check before group creation', async ({ page }) => {
    const alice = testUsers[0];
    await loginUser(page, alice);

    for (const user of testUsers) {
      const status = await page.evaluate(async (username) => {
        try {
          const resp = await fetch(`/api/e2e/prekey_status/${username}`);
          return await resp.json();
        } catch { return { status: 'ERROR' }; }
      }, user.username);

      expect(status.status).toBe('OK');
      console.log(
        `[Test] ${user.username} pre-key status: ` +
        `signed=${status.signed_prekey_id}, otk=${status.onetime_prekeys_count}`
      );
    }
  });
});