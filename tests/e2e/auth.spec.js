import { test, expect } from '@playwright/test';
import {
  waitForCryptoReady,
  waitForPreKeysStored,
  waitForPreKeyWorkerComplete,
  waitForButtonsReady,
  registerUser,
  loginUser,
  logoutUser,
  generateTestUser
} from '../helpers/e2e-helpers.js';

test.describe('Authentication', () => {
  test('user can register', async ({ page }) => {
    const user = generateTestUser('reg');
    
    await page.goto('/register');
    await page.fill('#username', user.username);
    await page.fill('#password', user.password);
    await page.fill('#confirm-password', user.password);
    await page.fill('#e2e-passphrase', user.e2ePassphrase);
    await page.click('button[type="submit"]');

    await page.waitForURL(/.*\/chat/, { timeout: 15000 });
    const usernameElement = page.locator('[data-username]');
    await expect(usernameElement).toHaveAttribute('data-username', user.username);
  });

  test('user can login with IndexedDB passphrase persistence', async ({ page }) => {
    const user = generateTestUser('login');
    await registerUser(page, user);
    await logoutUser(page);

    await loginUser(page, user);
    
    const usernameElement = page.locator('[data-username]');
    await expect(usernameElement).toHaveAttribute('data-username', user.username);
  });

  test('user can logout', async ({ page }) => {
    const user = generateTestUser('logout');
    await registerUser(page, user);
    await logoutUser(page);

    const sessionCleared = await page.evaluate(() =>
      sessionStorage.getItem('e2e_current_user') === null
    );
    expect(sessionCleared).toBe(true);
  });

  test('session is invalidated after logout', async ({ page }) => {
    const user = generateTestUser('session');
    await registerUser(page, user);
    await logoutUser(page);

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
    const user = generateTestUser('persist');
    await registerUser(page, user);

    // Verify passphrase is stored in IndexedDB before reload
    const passphraseBeforeReload = await page.evaluate(async (username) => {
      const db = await new Promise((resolve, reject) => {
        const req = indexedDB.open('e2e-crypto-store');
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error);
      });
      
      const metaKey = `${username}:meta:passphrase`;
      const result = await new Promise(r => {
        const tx = db.transaction('keystore', 'readonly');
        const req = tx.objectStore('keystore').get(metaKey);
        req.onsuccess = () => r(req.result);
        req.onerror = () => r(null);
      });
      
      db.close();
      return result?.value || null;
    }, user.username);

    expect(passphraseBeforeReload).toBe(user.e2ePassphrase);

    // Reload the page
    await page.reload();
    
    // Wait a moment for the app to initialize
    await page.waitForTimeout(2000);

    // Check if passphrase is STILL in IndexedDB after reload
    // This is the key assertion - IndexedDB should persist across reloads
    const passphraseAfterReload = await page.evaluate(async (username) => {
      const db = await new Promise((resolve, reject) => {
        const req = indexedDB.open('e2e-crypto-store');
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error);
      });
      
      const metaKey = `${username}:meta:passphrase`;
      const result = await new Promise(r => {
        const tx = db.transaction('keystore', 'readonly');
        const req = tx.objectStore('keystore').get(metaKey);
        req.onsuccess = () => r(req.result);
        req.onerror = () => r(null);
      });
      
      db.close();
      return result?.value || null;
    }, user.username);

    // The passphrase should still be there
    expect(passphraseAfterReload).toBe(user.e2ePassphrase);

    // Now verify that if we need to re-login (because Flask session may have expired),
    // the crypto manager initializes WITHOUT showing the passphrase modal
    // (because it loads from IndexedDB)
    
    const currentUrl = page.url();
    if (currentUrl.includes('/login')) {
      // Flask session expired, need to re-login
      // But the passphrase should auto-load from IndexedDB
      await page.fill('#username', user.username);
      await page.fill('#password', user.password);
      await page.click('button[type="submit"]');
      await page.waitForURL(/.*\/chat/, { timeout: 15000 });
    }

    // The passphrase modal should NOT appear because passphrase is in IndexedDB
    const modalVisible = await page.locator('#passphrase-modal').isVisible().catch(() => false);
    expect(modalVisible).toBe(false);

    // Crypto should initialize successfully using the stored passphrase
    await waitForCryptoReady(page);

    const cryptoInitialized = await page.evaluate(() =>
      window.cryptoManager && window.cryptoManager.isInitialized()
    );
    expect(cryptoInitialized).toBe(true);
  });

  test('pre-keys are stored in user-namespaced keys', async ({ page }) => {
    const user = generateTestUser('prekey');
    await registerUser(page, user);

    const storeInfo = await page.evaluate(async (username) => {
      const db = await new Promise((resolve, reject) => {
        const req = indexedDB.open('e2e-crypto-store');
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error);
      });
      
      const storeName = 'keystore';
      const storeNames = Array.from(db.objectStoreNames);
      
      if (!storeNames.includes(storeName)) {
        db.close();
        return { storeExists: false, signedCount: 0, otCount: 0, hasPassphrase: false };
      }
      
      const all = await new Promise(r => {
        const tx = db.transaction(storeName, 'readonly');
        const req = tx.objectStore(storeName).getAll();
        req.onsuccess = () => r(req.result || []);
        req.onerror = () => r([]);
      });
      
      const signedPrefix = `${username}:signed:`;
      const otPrefix = `${username}:onetime:`;
      const metaKey = `${username}:meta:passphrase`;
      
      db.close();
      
      return {
        storeExists: true,
        signedCount: all.filter(r => r.id?.startsWith(signedPrefix)).length,
        otCount: all.filter(r => r.id?.startsWith(otPrefix)).length,
        hasPassphrase: all.some(r => r.id === metaKey && r.value)
      };
    }, user.username);

    expect(storeInfo.storeExists).toBe(true);
    expect(storeInfo.signedCount).toBeGreaterThan(0);
    expect(storeInfo.otCount).toBeGreaterThan(0);
    expect(storeInfo.hasPassphrase).toBe(true);
  });
});