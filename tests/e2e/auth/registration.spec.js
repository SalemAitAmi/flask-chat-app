import { test, expect } from '@playwright/test';
import { registerUser, generateTestUser, waitForCryptoReady, readKeystore } from '../../helpers/e2e/actions.js';

test.describe('Registration', () => {
  test('registers, lands on the chat list with crypto ready and pre-keys uploaded', async ({ page }) => {
    const user = generateTestUser('reg');
    await registerUser(page, user);
    await expect(page.locator('[data-username]')).toHaveAttribute('data-username', user.username);
    const status = await page.evaluate(async (u) => (await fetch(`/api/e2e/prekey_status/${u}`)).json(), user.username);
    expect(status.signed_prekey_id).toBe(1);
    expect(status.unclaimed_onetime_count).toBeGreaterThan(0);
  });

  test('caches only wrapped seeds (password + tab session) and survives a reload without prompting', async ({ page }) => {
    const user = generateTestUser('seed');
    await registerUser(page, user);
    const mine = (await readKeystore(page)).filter(r => r.id.startsWith(`${user.username}:`));
    expect(mine.map(r => r.id.split(':')[1]).sort()).toEqual(['seed-password', 'seed-session']);
    expect(mine.every(r => !('seed' in r))).toBe(true);
    const json = JSON.stringify(mine);
    expect(json).not.toContain(user.e2ePassphrase);
    expect(json).not.toContain(user.password);
    await page.reload();
    await waitForCryptoReady(page);
    expect(await page.locator('#passphrase-modal').isVisible().catch(() => false)).toBe(false);
  });

  test('rejects duplicate usernames with an accurate message', async ({ page }) => {
    const user = generateTestUser('dup');
    await registerUser(page, user);
    await page.click('a[href="/logout"]');
    await page.waitForURL(/.*\/login/);
    await page.goto('/register');
    await page.fill('#username', user.username);
    await page.fill('#password', user.password);
    await page.fill('#confirm-password', user.password);
    await page.fill('#e2e-passphrase', 'another-passphrase');
    await page.click('button[type="submit"]');
    await expect(page.locator('#error-message')).toContainText('already exists');
  });
});