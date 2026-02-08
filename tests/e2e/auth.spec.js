import { test, expect } from '@playwright/test';

/**
 * Wait for crypto manager to be initialized.
 */
async function waitForCryptoReady(page, timeout = 30000) {
  await page.waitForFunction(() =>
    window.cryptoManager && window.cryptoManager.isInitialized(),
    { timeout }
  );
}

/**
 * Wait for pre-key generation to complete by checking IndexedDB.
 * Uses the new per-user store naming convention.
 */
async function waitForPreKeysStored(page, username, timeout = 60000) {
  const startTime = Date.now();
  
  while (Date.now() - startTime < timeout) {
    const result = await page.evaluate(async (user) => {
      try {
        // Open the database
        const db = await new Promise((resolve, reject) => {
          const req = indexedDB.open('e2e-crypto-store');
          req.onsuccess = () => resolve(req.result);
          req.onerror = () => reject(req.error);
        });
        
        const signedStoreName = `user:${user}:signed`;
        const otStoreName = `user:${user}:onetime`;
        
        // Check if stores exist
        if (!db.objectStoreNames.contains(signedStoreName) ||
            !db.objectStoreNames.contains(otStoreName)) {
          db.close();
          return { signedCount: 0, otCount: 0, storesExist: false };
        }
        
        const signedCount = await new Promise((resolve) => {
          const tx = db.transaction(signedStoreName, 'readonly');
          const req = tx.objectStore(signedStoreName).count();
          req.onsuccess = () => resolve(req.result);
          req.onerror = () => resolve(0);
        });
        
        const otCount = await new Promise((resolve) => {
          const tx = db.transaction(otStoreName, 'readonly');
          const req = tx.objectStore(otStoreName).count();
          req.onsuccess = () => resolve(req.result);
          req.onerror = () => resolve(0);
        });
        
        db.close();
        return { signedCount, otCount, storesExist: true };
      } catch (e) {
        return { signedCount: 0, otCount: 0, error: e.message };
      }
    }, username);
    
    if (result.signedCount > 0 && result.otCount > 0) {
      console.log(`[Test] Pre-keys ready for ${username}: ${result.signedCount} signed, ${result.otCount} OTK`);
      return result;
    }
    
    await page.waitForTimeout(500);
  }
  
  throw new Error(`Timeout waiting for pre-keys to be stored for ${username}`);
}

/**
 * Wait for the pre-key worker to complete.
 */
async function waitForPreKeyWorkerComplete(page, timeout = 60000) {
  const progressBanner = page.locator('#banner-container:has-text("Setting up end-to-end encryption")');
  const startTime = Date.now();
  
  while (Date.now() - startTime < timeout) {
    if (!(await progressBanner.isVisible().catch(() => false))) {
      await page.waitForTimeout(1000);
      if (!(await progressBanner.isVisible().catch(() => false))) {
        return;
      }
    }
    await page.waitForTimeout(500);
  }
  
  console.warn('[Test] Pre-key worker wait timed out');
}

/**
 * Wait for buttons to be enabled.
 */
async function waitForButtonsReady(page, timeout = 30000) {
  await page.waitForSelector('a[href="/logout"]:not([data-disabled="true"])', { timeout });
  const newChatBtn = page.locator('a[href="/new_chat"]');
  if (await newChatBtn.count() > 0) {
    await page.waitForSelector('a[href="/new_chat"]:not([data-disabled="true"])', { timeout });
  }
}

/**
 * Handle passphrase modal if it appears.
 */
async function handlePassphraseModal(page, passphrase) {
  const modal = page.locator('#passphrase-modal');
  if (await modal.isVisible({ timeout: 2000 }).catch(() => false)) {
    await page.fill('#passphrase-input', passphrase);
    await page.click('#passphrase-ok');
    await page.waitForTimeout(500);
  }
}

/**
 * Complete registration and wait for everything to be ready.
 */
async function registerAndWaitForPreKeys(page, user) {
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

test.describe('Authentication', () => {
  test('user can register', async ({ page }) => {
    const username = `testuser_${Date.now()}`;
    const password = 'testpassword123';
    const e2ePassphrase = 'e2epassphrase456';

    await page.goto('/register');
    await page.fill('#username', username);
    await page.fill('#password', password);
    await page.fill('#confirm-password', password);
    await page.fill('#e2e-passphrase', e2ePassphrase);
    await page.click('button[type="submit"]');

    await page.waitForURL(/.*\/chat/, { timeout: 15000 });

    const usernameElement = page.locator('[data-username]');
    await expect(usernameElement).toHaveAttribute('data-username', username);
  });

  test('user can login with IndexedDB passphrase persistence', async ({ page }) => {
    const username = `logintest_${Date.now()}`;
    const password = 'loginpassword123';
    const e2ePassphrase = 'logine2epassphrase456';

    await registerAndWaitForPreKeys(page, { username, password, e2ePassphrase });

    // Logout
    await page.click('a[href="/logout"]');
    await page.waitForURL(/.*\/login/);

    // Login - passphrase should be auto-loaded from IndexedDB
    await page.fill('#username', username);
    await page.fill('#password', password);
    await page.click('button[type="submit"]');
    await page.waitForURL(/.*\/chat/, { timeout: 15000 });

    // Should NOT need passphrase modal since it's stored
    await waitForCryptoReady(page);
    
    // Verify we're logged in
    const usernameElement = page.locator('[data-username]');
    await expect(usernameElement).toHaveAttribute('data-username', username);
  });

  test('user can logout', async ({ page }) => {
    const username = `logouttest_${Date.now()}`;
    const password = 'logoutpassword123';
    const e2ePassphrase = 'logoute2epassphrase456';

    await registerAndWaitForPreKeys(page, { username, password, e2ePassphrase });

    await page.click('a[href="/logout"]');
    await page.waitForURL(/.*\/login/);

    const sessionCleared = await page.evaluate(() =>
      sessionStorage.getItem('e2e_current_user') === null
    );
    expect(sessionCleared).toBe(true);
  });

  test('session is invalidated after logout', async ({ page }) => {
    const username = `sessiontest_${Date.now()}`;
    const password = 'sessionpass123';
    const e2ePassphrase = 'sessione2epass456';

    await registerAndWaitForPreKeys(page, { username, password, e2ePassphrase });

    await page.click('a[href="/logout"]');
    await page.waitForURL(/.*\/login/);

    await page.goto('/chat', { waitUntil: 'networkidle' });
    expect(page.url()).toContain('/login');
  });

  test('invalid credentials are rejected', async ({ page }) => {
    await page.goto('/login');
    await page.fill('#username', 'nonexistent');
    await page.fill('#password', 'wrongpassword');
    await page.click('button[type="submit"]');
    await expect(page).toHaveURL(/.*\/login/);
  });

  test('IndexedDB passphrase survives page reload', async ({ page }) => {
    const username = `idb_persist_${Date.now()}`;
    const password = 'persist123';
    const e2ePassphrase = 'persist_e2e_456';

    await registerAndWaitForPreKeys(page, { username, password, e2ePassphrase });

    await page.reload();
    await page.waitForURL(/.*\/chat/, { timeout: 15000 });
    
    // Should auto-load passphrase, no modal needed
    await waitForCryptoReady(page);
  });

  test('pre-keys are stored in user-specific stores', async ({ page }) => {
    const username = `prekey_store_${Date.now()}`;
    const password = 'prekey123';
    const e2ePassphrase = 'prekey_e2e_456';

    await registerAndWaitForPreKeys(page, { username, password, e2ePassphrase });

    // Verify the per-user stores exist and have data
    const storeInfo = await page.evaluate(async (user) => {
      const db = await new Promise((resolve, reject) => {
        const req = indexedDB.open('e2e-crypto-store');
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error);
      });
      
      const signedStore = `user:${user}:signed`;
      const otStore = `user:${user}:onetime`;
      const metaStore = `user:${user}:meta`;
      
      const storeNames = Array.from(db.objectStoreNames);
      
      let signedCount = 0, otCount = 0, hasPassphrase = false;
      
      if (storeNames.includes(signedStore)) {
        signedCount = await new Promise(r => {
          const tx = db.transaction(signedStore, 'readonly');
          const req = tx.objectStore(signedStore).count();
          req.onsuccess = () => r(req.result);
          req.onerror = () => r(0);
        });
      }
      
      if (storeNames.includes(otStore)) {
        otCount = await new Promise(r => {
          const tx = db.transaction(otStore, 'readonly');
          const req = tx.objectStore(otStore).count();
          req.onsuccess = () => r(req.result);
          req.onerror = () => r(0);
        });
      }
      
      if (storeNames.includes(metaStore)) {
        const passRec = await new Promise(r => {
          const tx = db.transaction(metaStore, 'readonly');
          const req = tx.objectStore(metaStore).get('passphrase');
          req.onsuccess = () => r(req.result);
          req.onerror = () => r(null);
        });
        hasPassphrase = !!passRec?.value;
      }
      
      db.close();
      
      return {
        storeNames,
        userStoresExist: storeNames.includes(signedStore) && 
                         storeNames.includes(otStore) && 
                         storeNames.includes(metaStore),
        signedCount,
        otCount,
        hasPassphrase
      };
    }, username);

    expect(storeInfo.userStoresExist).toBe(true);
    expect(storeInfo.signedCount).toBeGreaterThan(0);
    expect(storeInfo.otCount).toBeGreaterThan(0);
    expect(storeInfo.hasPassphrase).toBe(true);
    
    console.log(`[Test] User stores: ${storeInfo.signedCount} signed, ${storeInfo.otCount} OTK, passphrase: ${storeInfo.hasPassphrase}`);
  });
});