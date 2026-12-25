/**
 * Page-level actions shared by the Playwright specs.
 */
export function generateTestUser(prefix = 'user') {
  const id = `${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
  return { username: `${prefix}_${id}`, password: `${prefix}pass123`, e2ePassphrase: `${prefix}-e2e-passphrase` };
}

export async function waitForCryptoReady(page, timeout = 30000) {
  await page.waitForFunction(() => window.cryptoStatus && window.cryptoStatus.isInitialized(), { timeout });
}

export async function handlePassphraseModal(page, passphrase) {
  const modal = page.locator('#passphrase-modal');
  if (await modal.isVisible({ timeout: 3000 }).catch(() => false)) {
    await page.fill('#passphrase-input', passphrase);
    await page.click('#passphrase-ok');
  }
}

export async function registerUser(page, user) {
  await page.goto('/register');
  await page.fill('#username', user.username);
  await page.fill('#password', user.password);
  await page.fill('#confirm-password', user.password);
  await page.fill('#e2e-passphrase', user.e2ePassphrase);
  await page.click('button[type="submit"]');
  await page.waitForURL(/.*\/chat$/, { timeout: 30000 });
  await waitForCryptoReady(page);
}

export async function loginUser(page, user) {
  await page.goto('/login');
  await page.fill('#username', user.username);
  await page.fill('#password', user.password);
  await page.click('button[type="submit"]');
  await page.waitForURL(/.*\/chat$/, { timeout: 30000 });
  await handlePassphraseModal(page, user.e2ePassphrase);
  await waitForCryptoReady(page);
}

export async function logoutUser(page) {
  await page.click('a[href="/logout"]');
  await page.waitForURL(/.*\/login/);
}

export async function readKeystore(page) {
  return page.evaluate(async () => {
    const db = await new Promise((res, rej) => { const r = indexedDB.open('e2e-keystore'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
    if (!db.objectStoreNames.contains('records')) { db.close(); return []; }
    const all = await new Promise((res) => { const r = db.transaction('records', 'readonly').objectStore('records').getAll(); r.onsuccess = () => res(r.result); });
    db.close();
    return all;
  });
}

/** From the chat list, create a chat with `usernames`; returns the chat id. */
export async function createChatWith(page, usernames) {
  await page.waitForSelector('a[href="/new_chat"]:not([data-disabled="true"])');
  await page.click('a[href="/new_chat"]');
  await page.waitForURL(/.*\/new_chat/);
  for (const u of usernames) {
    await page.fill('#recipient-input', u);
    await page.keyboard.press('Space');
  }
  await page.click('button[type="submit"]');
  await page.waitForURL(/.*\/chat\/\d+$/, { timeout: 45000 });
  return Number(page.url().match(/\/chat\/(\d+)$/)[1]);
}

export async function openChat(page, chatId) {
  await page.goto(`/chat/${chatId}`);
  await waitForCryptoReady(page);
  await page.waitForSelector('#chat-name');
}

export async function sendMessage(page, text) {
  await page.locator('#message').fill(text);
  await page.keyboard.press('Enter');
  await page.locator(`.message-item:has-text("${text}")`).waitFor({ timeout: 15000 });
}

export async function expectMessageVisible(page, text) {
  await page.locator(`.message-item:has-text("${text}")`).waitFor({ timeout: 20000 });
}

export async function newUserContext(browser, user) {
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  await loginUser(page, user);
  return { ctx, page };
}