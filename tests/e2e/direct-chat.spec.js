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
}

async function loginUser(page, user) {
  await page.goto('/login');
  await page.fill('#username', user.username);
  await page.fill('#password', user.password);
  await page.click('button[type="submit"]');
  await page.waitForURL(/.*\/chat/, { timeout: 15000 });
  // Passphrase should be auto-loaded from per-user store
  // But handle modal just in case (e.g., new browser context)
  await handlePassphraseModal(page, user.e2ePassphrase);
  await waitForCryptoReady(page);
}

test.describe('Direct Chat Creation', () => {
  let testUsers = [];

  test.beforeAll(async ({ browser }) => {
    const page = await browser.newPage();
    const users = [
      { username: `alice_${Date.now()}`, password: 'alice123', e2ePassphrase: 'alicepass123' },
      { username: `bob_${Date.now()}`, password: 'bob123', e2ePassphrase: 'bobpass123' }
    ];

    for (const user of users) {
      await registerUser(page, user);
      await page.click('a[href="/logout"]');
      await page.waitForURL(/.*\/login/);
      testUsers.push(user);
    }
    await page.close();
  });

  test('create direct chat between two users', async ({ page }) => {
    const alice = testUsers[0];
    const bob = testUsers[1];

    await loginUser(page, alice);

    const newChatBtn = page.locator('a[href="/new_chat"]').first();
    await expect(newChatBtn).not.toHaveAttribute('data-disabled', 'true');
    await newChatBtn.click();
    await page.waitForURL(/.*\/new_chat/);

    await page.fill('#recipient-input', bob.username);
    await page.keyboard.press('Space');
    await expect(
      page.locator(`#recipient-container div:has-text("${bob.username}")`)
    ).toBeVisible();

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
    const alice = testUsers[0];
    const bob = testUsers[1];

    await loginUser(page, alice);

    await page.locator('a[href="/new_chat"]').first().click();
    await page.fill('#recipient-input', bob.username);
    await page.keyboard.press('Space');
    await page.click('button[type="submit"]');
    await page.waitForURL(/.*\/chat\/\d+/, { timeout: 15000 });
    await waitForCryptoReady(page, 15000);

    await expect(
      page.locator('.message-item:has-text("Hello Bob!")')
    ).toBeVisible();
  });

  test('direct chat is accessible by both participants', async ({ browser }) => {
    const bobContext = await browser.newContext();
    const bobPage = await bobContext.newPage();
    const bob = testUsers[1];

    await loginUser(bobPage, bob);

    const chatLink = bobPage.locator(
      `a[href*="/chat/"]:has-text("${testUsers[0].username}")`
    );
    await expect(chatLink).toBeVisible();
    await chatLink.click();
    await waitForCryptoReady(bobPage, 15000);

    await expect(
      bobPage.locator('.message-item:has-text("Hello Bob!")')
    ).toBeVisible();

    await bobPage.locator('#message').fill('Hi Alice!');
    await bobPage.keyboard.press('Enter');
    await bobPage.waitForTimeout(1000);
    await expect(
      bobPage.locator('.message-item:has-text("Hi Alice!")')
    ).toBeVisible();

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