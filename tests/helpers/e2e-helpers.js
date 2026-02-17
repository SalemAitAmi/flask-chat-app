/**
 * Unified E2E test helpers.
 */

export async function waitForCryptoReady(page, timeout = 30000) {
  await page.waitForFunction(
    () => window.cryptoManager && window.cryptoManager.isInitialized(),
    { timeout }
  );
}

export async function waitForPreKeysStored(page, username, timeout = 60000) {
  const startTime = Date.now();
  
  while (Date.now() - startTime < timeout) {
    const result = await page.evaluate(async (user) => {
      try {
        const db = await new Promise((resolve, reject) => {
          const req = indexedDB.open('e2e-crypto-store');
          req.onsuccess = () => resolve(req.result);
          req.onerror = () => reject(req.error);
        });
        
        const storeName = 'keystore';
        if (!db.objectStoreNames.contains(storeName)) {
          db.close();
          return { signedCount: 0, otCount: 0, storeExists: false };
        }
        
        const all = await new Promise((resolve) => {
          const tx = db.transaction(storeName, 'readonly');
          const req = tx.objectStore(storeName).getAll();
          req.onsuccess = () => resolve(req.result || []);
          req.onerror = () => resolve([]);
        });
        
        const signedCount = all.filter(r => r.id?.startsWith(`${user}:signed:`)).length;
        const otCount = all.filter(r => r.id?.startsWith(`${user}:onetime:`)).length;
        
        db.close();
        return { signedCount, otCount, storeExists: true };
      } catch (e) {
        return { signedCount: 0, otCount: 0, error: e.message };
      }
    }, username);
    
    if (result.signedCount > 0 && result.otCount > 0) {
      console.log(`[E2E] Pre-keys ready for ${username}: ${result.signedCount} signed, ${result.otCount} OTK`);
      return result;
    }
    
    await page.waitForTimeout(500);
  }
  
  throw new Error(`Timeout waiting for pre-keys for ${username}`);
}

export async function waitForPreKeyWorkerComplete(page, timeout = 60000) {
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
  
  console.warn('[E2E] Pre-key worker wait timed out');
}

export async function waitForButtonsReady(page, timeout = 30000) {
  await page.waitForSelector('a[href="/logout"]:not([data-disabled="true"])', { timeout });
  const newChatBtn = page.locator('a[href="/new_chat"]');
  if (await newChatBtn.count() > 0) {
    await page.waitForSelector('a[href="/new_chat"]:not([data-disabled="true"])', { timeout });
  }
}

export async function handlePassphraseModal(page, passphrase) {
  const modal = page.locator('#passphrase-modal');
  if (await modal.isVisible({ timeout: 2000 }).catch(() => false)) {
    await page.fill('#passphrase-input', passphrase);
    await page.click('#passphrase-ok');
    await page.waitForTimeout(500);
  }
}

export async function waitForPreKeysUploaded(page, username, timeout = 30000) {
  await page.waitForFunction(async (user) => {
    try {
      const resp = await fetch(`/api/e2e/prekey_status/${user}`);
      const data = await resp.json();
      return data.status === 'OK' &&
        data.signed_prekey_id !== null &&
        data.onetime_prekeys_count > 0;
    } catch {
      return false;
    }
  }, username, { timeout });
}

export function generateTestUser(prefix = 'user') {
  const id = `${Date.now()}_${Math.random().toString(36).substr(2, 5)}`;
  return {
    username: `${prefix}_${id}`,
    password: `${prefix}pass123`,
    e2ePassphrase: `${prefix}e2e456`
  };
}

export async function registerUser(page, user) {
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

export async function registerUserFully(page, user) {
  await registerUser(page, user);
  await waitForPreKeysUploaded(page, user.username);
}

export async function loginUser(page, user) {
  await page.goto('/login');
  await page.fill('#username', user.username);
  await page.fill('#password', user.password);
  await page.click('button[type="submit"]');
  await page.waitForURL(/.*\/chat/, { timeout: 15000 });

  await page.waitForFunction(
    (username) => sessionStorage.getItem('e2e_current_user') === username,
    user.username,
    { timeout: 5000 }
  );

  await handlePassphraseModal(page, user.e2ePassphrase);
  await waitForCryptoReady(page);
}

export async function logoutUser(page) {
  await page.click('a[href="/logout"]');
  await page.waitForURL(/.*\/login/);
}