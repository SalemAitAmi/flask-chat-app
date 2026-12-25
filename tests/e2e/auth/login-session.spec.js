import { test, expect } from '@playwright/test';
import { registerUser, loginUser, logoutUser, generateTestUser, waitForCryptoReady, readKeystore } from '../../helpers/e2e/actions.js';

test.describe('Login, session unlock and device hygiene', () => {
  test('logout removes session copies; login on the same browser unwraps with the password (no prompt)', async ({ page }) => {
    const user = generateTestUser('login');
    await registerUser(page, user);
    await logoutUser(page);
    const ids = (await readKeystore(page)).map(r => r.id).filter(i => i.startsWith(`${user.username}:`));
    expect(ids).toEqual([`${user.username}:seed-password`]);
    expect(await page.evaluate((u) => sessionStorage.getItem(`e2e_unlock:${u}`), user.username)).toBeNull();
    await page.goto('/login');
    await page.fill('#username', user.username);
    await page.fill('#password', user.password);
    await page.click('button[type="submit"]');
    await page.waitForURL(/.*\/chat$/);
    await waitForCryptoReady(page);
    expect(await page.locator('#passphrase-modal').isVisible().catch(() => false)).toBe(false);
  });

  test('"Logout & forget this device" removes everything; next login needs the passphrase', async ({ page }) => {
    const user = generateTestUser('forget');
    await registerUser(page, user);
    await page.click('#logout-forget');
    await page.waitForURL(/.*\/login/);
    expect((await readKeystore(page)).filter(r => r.id.startsWith(`${user.username}:`))).toEqual([]);
    await page.fill('#username', user.username);
    await page.fill('#password', user.password);
    await page.click('button[type="submit"]');
    await expect(page.locator('#passphrase-modal')).toBeVisible();
    await page.fill('#passphrase-input', user.e2ePassphrase);
    await page.click('#passphrase-ok');
    await waitForCryptoReady(page);
  });

  test('login on a fresh browser prompts for the passphrase and rejects a wrong one', async ({ browser, page }) => {
    const user = generateTestUser('fresh');
    await registerUser(page, user);
    const ctx = await browser.newContext();
    const p2 = await ctx.newPage();
    await p2.goto('/login');
    await p2.fill('#username', user.username);
    await p2.fill('#password', user.password);
    await p2.click('button[type="submit"]');
    await p2.waitForURL(/.*\/chat$/);
    await expect(p2.locator('#passphrase-modal')).toBeVisible();
    await p2.fill('#passphrase-input', 'definitely-wrong-passphrase');
    await p2.click('#passphrase-ok');
    await expect(p2.locator('#passphrase-modal')).toContainText('did not match');
    await p2.fill('#passphrase-input', user.e2ePassphrase);
    await p2.click('#passphrase-ok');
    await waitForCryptoReady(p2);
    await ctx.close();
  });

  test('logged-out users cannot reach /chat', async ({ page }) => {
    const user = generateTestUser('guard');
    await registerUser(page, user);
    await logoutUser(page);
    await page.goto('/chat');
    await expect(page).toHaveURL(/.*\/login/);
  });

  test('invalid credentials stay on the login page', async ({ page }) => {
    await page.goto('/login');
    await page.fill('#username', 'nonexistent_user');
    await page.fill('#password', 'wrongpassword');
    page.once('dialog', d => d.accept());
    await page.click('button[type="submit"]');
    await expect(page).toHaveURL(/.*\/login/);
  });
});