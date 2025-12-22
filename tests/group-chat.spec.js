const { test, expect } = require('@playwright/test');

test.describe('Group Chat Creation', () => {
  let testUsers = [];
  
  test.beforeAll(async ({ browser }) => {
    // Create test users for group chat
    const page = await browser.newPage();
    
    const users = [
      { username: `group_alice_${Date.now()}`, password: 'alice123', e2ePassphrase: 'alicepass123' },
      { username: `group_bob_${Date.now()}`, password: 'bob123', e2ePassphrase: 'bobpass123' },
      { username: `group_charlie_${Date.now()}`, password: 'charlie123', e2ePassphrase: 'charliepass123' }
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
      await page.waitForFunction(() => !document.body.hasAttribute('data-crypto-initializing'), { timeout: 15000 });
      
      // Logout
      await page.click('a[href="/logout"]');
      
      testUsers.push(user);
    }
    
    await page.close();
  });
  
  test('create group chat with 3 members', async ({ page }) => {
    // Login as Alice (group creator)
    const alice = testUsers[0];
    const bob = testUsers[1];
    const charlie = testUsers[2];
    
    await page.goto('/login');
    await page.fill('#username', alice.username);
    await page.fill('#password', alice.password);
    await page.click('button[type="submit"]');
    await expect(page).toHaveURL(/.*\/chat/, { timeout: 10000 });
    
    // Handle passphrase modal if it appears
    await page.waitForTimeout(1000);
    const modal = await page.locator('#passphrase-modal');
    if (await modal.count() > 0 && await modal.isVisible()) {
      await page.fill('#passphrase-input', alice.e2ePassphrase);
      await page.click('#passphrase-ok');
      await page.waitForTimeout(500);
    }
    
    // Wait for crypto initialization to complete
    await page.waitForFunction(() => {
      return window.cryptoManager && window.cryptoManager.isInitialized() && 
             !document.body.hasAttribute('data-crypto-initializing');
    }, { timeout: 30000 });
    
    // Click New Chat - use first() to handle multiple elements
    const newChatBtn = await page.locator('a[href="/new_chat"]').first();
    await expect(newChatBtn).not.toHaveAttribute('data-disabled', 'true');
    await newChatBtn.click();
    await expect(page).toHaveURL(/.*\/new_chat/);
    
    // Wait for new chat page crypto to be ready
    await page.waitForFunction(() => {
      return window.cryptoManager && window.cryptoManager.isInitialized();
    }, { timeout: 10000 });
    
    // Add Bob as first recipient
    await page.fill('#recipient-input', bob.username);
    await page.keyboard.press('Space');
    
    // Add Charlie as second recipient
    await page.fill('#recipient-input', charlie.username);
    await page.keyboard.press('Space');
    
    // Verify both recipient chips were added
    const bobChip = await page.locator(`#recipient-container div:has-text("${bob.username}")`);
    const charlieChip = await page.locator(`#recipient-container div:has-text("${charlie.username}")`);
    await expect(bobChip).toBeVisible();
    await expect(charlieChip).toBeVisible();
    
    // Verify hint text indicates group chat
    const hint = await page.locator('#recipient-hint');
    await expect(hint).toContainText('Creating group chat with 2 recipients');
    
    // Create group chat
    await page.click('button[type="submit"]');
    
    // Should redirect to the new group chat
    await expect(page).toHaveURL(/.*\/chat\/\d+/, { timeout: 15000 });
    
    // Wait for chat page crypto
    await page.waitForFunction(() => {
      return window.cryptoManager && window.cryptoManager.isInitialized();
    }, { timeout: 10000 });
    
    // Verify it's a group chat using data attribute on chat-name element
    const chatNameElement = await page.locator('#chat-name');
    const isGroup = await chatNameElement.getAttribute('data-is-group');
    expect(isGroup).toBe('1');
    
    // Verify member count shows "X members" (group chats show member count)
    const memberCount = await page.locator('#chat-header-participants');
    await expect(memberCount).toContainText('members');
  });
  
  test('group members can access and send messages', async ({ browser }) => {
    // Test with Bob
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
    
    // Find the group chat - look for a chat link that shows member count (group indicator)
    // Group chats in the list show "X members" or have multiple participant names
    const groupChatLink = await bobPage.locator('a[href*="/chat/"]').filter({
      has: bobPage.locator('h3:has-text(",")') // Group chats show "user1, user2" format
    }).first();
    
    // If not found by comma, try finding any chat link
    let chatLink = groupChatLink;
    if (await groupChatLink.count() === 0) {
      chatLink = await bobPage.locator('a[href*="/chat/"]').first();
    }
    
    await expect(chatLink).toBeVisible();
    await chatLink.click();
    
    // Wait for chat page crypto
    await bobPage.waitForFunction(() => {
      return window.cryptoManager && window.cryptoManager.isInitialized();
    }, { timeout: 10000 });
    
    // Verify it's a group chat
    const chatNameElement = await bobPage.locator('#chat-name');
    const isGroup = await chatNameElement.getAttribute('data-is-group');
    expect(isGroup).toBe('1');
    
    // Verify Bob can see Alice's message
    const aliceMessage = await bobPage.locator('.message-item:has-text("Hello everyone!")');
    await expect(aliceMessage).toBeVisible();
    
    // Bob sends a message
    const messageInput = await bobPage.locator('#message');
    await messageInput.fill('Hey from Bob!');
    await bobPage.keyboard.press('Enter');
    
    // Verify Bob's message appears
    await bobPage.waitForTimeout(500);
    const bobMessage = await bobPage.locator('.message-item:has-text("Hey from Bob!")');
    await expect(bobMessage).toBeVisible();
    
    await bobContext.close();
    
    // Test with Charlie
    const charlieContext = await browser.newContext();
    const charliePage = await charlieContext.newPage();
    
    const charlie = testUsers[2];
    
    // Login as Charlie
    await charliePage.goto('/login');
    await charliePage.fill('#username', charlie.username);
    await charliePage.fill('#password', charlie.password);
    await charliePage.click('button[type="submit"]');
    await expect(charliePage).toHaveURL(/.*\/chat/, { timeout: 10000 });
    
    // Handle passphrase modal
    await charliePage.waitForTimeout(1000);
    const charlieModal = await charliePage.locator('#passphrase-modal');
    if (await charlieModal.count() > 0 && await charlieModal.isVisible()) {
      await charliePage.fill('#passphrase-input', charlie.e2ePassphrase);
      await charliePage.click('#passphrase-ok');
      await charliePage.waitForTimeout(500);
    }
    
    // Wait for initialization
    await charliePage.waitForFunction(() => {
      return window.cryptoManager && window.cryptoManager.isInitialized() && 
             !document.body.hasAttribute('data-crypto-initializing');
    }, { timeout: 30000 });
    
    // Find and click the group chat
    const charlieGroupChat = await charliePage.locator('a[href*="/chat/"]').first();
    await charlieGroupChat.click();
    
    // Wait for chat page crypto
    await charliePage.waitForFunction(() => {
      return window.cryptoManager && window.cryptoManager.isInitialized();
    }, { timeout: 10000 });
    
    // Verify Charlie can see both messages
    const aliceMsg = await charliePage.locator('.message-item:has-text("Hello everyone!")');
    const bobMsg = await charliePage.locator('.message-item:has-text("Hey from Bob!")');
    await expect(aliceMsg).toBeVisible();
    await expect(bobMsg).toBeVisible();
    
    // Charlie sends a message
    const charlieInput = await charliePage.locator('#message');
    await charlieInput.fill('Charlie here!');
    await charliePage.keyboard.press('Enter');
    
    // Verify Charlie's message appears
    await charliePage.waitForTimeout(500);
    const charlieMessage = await charliePage.locator('.message-item:has-text("Charlie here!")');
    await expect(charlieMessage).toBeVisible();
    
    await charlieContext.close();
  });
  
  test('group chat displays member names correctly', async ({ page }) => {
    // Login as Alice to check the group chat display
    const alice = testUsers[0];
    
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
    
    // Click on the group chat
    const groupChatLink = await page.locator('a[href*="/chat/"]').first();
    await groupChatLink.click();
    
    // Wait for chat page crypto
    await page.waitForFunction(() => {
      return window.cryptoManager && window.cryptoManager.isInitialized();
    }, { timeout: 10000 });
    
    // Verify it's a group chat
    const chatNameElement = await page.locator('#chat-name');
    const isGroup = await chatNameElement.getAttribute('data-is-group');
    expect(isGroup).toBe('1');
    
    // In a group chat, sender names should be displayed for messages from others
    // Find Bob's message and verify it shows his username
    const bobMessageContainer = await page.locator('.message-item:has-text("Hey from Bob!")');
    await expect(bobMessageContainer).toBeVisible();
    
    // The sender name appears in a div below the message bubble for non-own messages
    const bobNameLabel = await bobMessageContainer.locator('.text-gray-400');
    await expect(bobNameLabel).toBeVisible();
    
    // Find Charlie's message and verify it shows his username
    const charlieMessageContainer = await page.locator('.message-item:has-text("Charlie here!")');
    await expect(charlieMessageContainer).toBeVisible();
    
    const charlieNameLabel = await charlieMessageContainer.locator('.text-gray-400');
    await expect(charlieNameLabel).toBeVisible();
    
    // Alice's own message should not show her name (it's aligned right, no sender label)
    const aliceMessageContainer = await page.locator('.message-item:has-text("Hello everyone!")');
    await expect(aliceMessageContainer).toBeVisible();
    
    // Own messages are text-right and don't have the sender name div
    const aliceTextRight = await aliceMessageContainer.getAttribute('class');
    expect(aliceTextRight).toContain('text-right');
  });
});