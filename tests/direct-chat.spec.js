const { test, expect } = require('@playwright/test');

test.describe('Direct Chat Creation', () => {
  let testUsers = [];
  
  test.beforeAll(async ({ browser }) => {
    // Create test users
    const page = await browser.newPage();
    
    const users = [
      { username: `alice_${Date.now()}`, password: 'alice123', e2ePassphrase: 'alicepass123' },
      { username: `bob_${Date.now()}`, password: 'bob123', e2ePassphrase: 'bobpass123' }
    ];
    
    for (const user of users) {
      await page.goto('/register');
      await page.fill('#username', user.username);
      await page.fill('#password', user.password);
      await page.fill('#confirm-password', user.password);
      await page.fill('#e2e-passphrase', user.e2ePassphrase);
      await page.click('button[type="submit"]');
      await expect(page).toHaveURL(/.*\/chat/, { timeout: 10000 });
      
      // Wait for initialization
      await page.waitForFunction(() => !document.body.hasAttribute('data-crypto-initializing'), { timeout: 10000 });
      
      // Logout
      await page.click('a[href="/logout"]');
      
      testUsers.push(user);
    }
    
    await page.close();
  });
  
  test('create direct chat between two users', async ({ page }) => {
    // Login as first user (Alice)
    const alice = testUsers[0];
    const bob = testUsers[1];
    
    await page.goto('/login');
    await page.fill('#username', alice.username);
    await page.fill('#password', alice.password);
    await page.click('button[type="submit"]');
    await expect(page).toHaveURL(/.*\/chat/, { timeout: 10000 });
    
    // Handle passphrase modal if it appears
    await page.waitForTimeout(1000); // Give modal time to appear
    const modal = await page.locator('#passphrase-modal');
    if (await modal.count() > 0 && await modal.isVisible()) {
      await page.fill('#passphrase-input', alice.e2ePassphrase);
      await page.click('#passphrase-ok');
      await page.waitForTimeout(500);
    }
    
    // Wait for crypto initialization to complete
    await page.waitForFunction(() => {
      // Check if cryptoManager is available and initialized
      return window.cryptoManager && window.cryptoManager.isInitialized() && 
             !document.body.hasAttribute('data-crypto-initializing');
    }, { timeout: 30000 });
    
    // Verify New Chat button is enabled - use first() to handle multiple elements
    const newChatBtn = await page.locator('a[href="/new_chat"]').first();
    await expect(newChatBtn).not.toHaveAttribute('data-disabled', 'true');
    
    // Click New Chat
    await newChatBtn.click();
    await expect(page).toHaveURL(/.*\/new_chat/);
    
    // Add Bob as recipient
    await page.fill('#recipient-input', bob.username);
    await page.keyboard.press('Space');
    
    // Verify recipient chip was added
    const recipientChip = await page.locator(`#recipient-container div:has-text("${bob.username}")`);
    await expect(recipientChip).toBeVisible();
    
    // Create chat
    await page.click('button[type="submit"]');
    
    // Should redirect to the new chat
    await expect(page).toHaveURL(/.*\/chat\/\d+/, { timeout: 10000 });
    
    // Wait for chat page crypto initialization
    await page.waitForFunction(() => {
      return window.cryptoManager && window.cryptoManager.isInitialized();
    }, { timeout: 10000 });
    
    // Verify chat header shows Bob's name
    const chatHeader = await page.locator('#chat-name');
    await expect(chatHeader).toContainText(bob.username);
    
    // Send a test message
    const messageInput = await page.locator('#message');
    await messageInput.fill('Hello Bob!');
    await page.keyboard.press('Enter');
    
    // Verify message appears in chat
    await page.waitForTimeout(500);
    const messageElement = await page.locator('.message-item:has-text("Hello Bob!")');
    await expect(messageElement).toBeVisible();
  });
  
  test('prevent duplicate direct chat creation', async ({ page }) => {
    // Login as Alice
    const alice = testUsers[0];
    const bob = testUsers[1];
    
    await page.goto('/login');
    await page.fill('#username', alice.username);
    await page.fill('#password', alice.password);
    await page.click('button[type="submit"]');
    await expect(page).toHaveURL(/.*\/chat/, { timeout: 10000 });
    
    // Handle passphrase modal
    await page.waitForTimeout(1000);
    const modal = await page.locator('#passphrase-modal');
    if (await modal.count() > 0 && await modal.isVisible()) {
      await page.fill('#passphrase-input', alice.e2ePassphrase);
      await page.click('#passphrase-ok');
      await page.waitForTimeout(500);
    }
    
    // Wait for initialization
    await page.waitForFunction(() => {
      return window.cryptoManager && window.cryptoManager.isInitialized() && 
             !document.body.hasAttribute('data-crypto-initializing');
    }, { timeout: 30000 });
    
    // Try to create another chat with Bob
    await page.locator('a[href="/new_chat"]').first().click();
    await page.fill('#recipient-input', bob.username);
    await page.keyboard.press('Space');
    await page.click('button[type="submit"]');
    
    // Should redirect to existing chat (server prevents duplicates)
    await expect(page).toHaveURL(/.*\/chat\/\d+/, { timeout: 10000 });
    
    // Wait for chat crypto
    await page.waitForFunction(() => {
      return window.cryptoManager && window.cryptoManager.isInitialized();
    }, { timeout: 10000 });
    
    // Verify it's the same chat by checking for the previous message
    const previousMessage = await page.locator('.message-item:has-text("Hello Bob!")');
    await expect(previousMessage).toBeVisible();
  });
  
  test('direct chat is accessible by both participants', async ({ browser }) => {
    // Create new context for Bob
    const bobContext = await browser.newContext();
    const bobPage = await bobContext.newPage();
    
    const bob = testUsers[1];
    
    // Login as Bob
    await bobPage.goto('/login');
    await bobPage.fill('#username', bob.username);
    await bobPage.fill('#password', bob.password);
    await bobPage.click('button[type="submit"]');
    await expect(bobPage).toHaveURL(/.*\/chat/, { timeout: 10000 });
    
    // Handle passphrase modal
    await bobPage.waitForTimeout(1000);
    const modal = await bobPage.locator('#passphrase-modal');
    if (await modal.count() > 0 && await modal.isVisible()) {
      await bobPage.fill('#passphrase-input', bob.e2ePassphrase);
      await bobPage.click('#passphrase-ok');
      await bobPage.waitForTimeout(500);
    }
    
    // Wait for initialization
    await bobPage.waitForFunction(() => {
      return window.cryptoManager && window.cryptoManager.isInitialized() && 
             !document.body.hasAttribute('data-crypto-initializing');
    }, { timeout: 30000 });
    
    // Bob should see the chat with Alice in the list
    const chatLink = await bobPage.locator(`a[href*="/chat/"]:has-text("${testUsers[0].username}")`);
    await expect(chatLink).toBeVisible();
    
    // Click on the chat
    await chatLink.click();
    
    // Wait for chat page crypto
    await bobPage.waitForFunction(() => {
      return window.cryptoManager && window.cryptoManager.isInitialized();
    }, { timeout: 10000 });
    
    // Bob shoul	 see Alice's message
    const aliceMessage = await bobPage.locator('.message-item:has-text("Hello Bob!")');
    await expect(aliceMessage).toBeVisible();
    
    // Bob sends a reply
    const messageInput = await bobPage.locator('#message');
    await messageInput.fill('Hi Alice!');
    await bobPage.keyboard.press('Enter');
    
    // Verify Bob's message appears
    await bobPage.waitForTimeout(500);
    const bobMessage = await bobPage.locator('.message-item:has-text("Hi Alice!")');
    await expect(bobMessage).toBeVisible();
    
    await bobContext.close();
  });
});