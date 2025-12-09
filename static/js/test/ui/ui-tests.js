/**
 * UI integration test suite using Playwright.
 * Tests user interaction with the actual web interface.
 * @module test/ui-tests
 */

/**
 * Test user registration through the UI.
 * @param {Object} page - Playwright page object
 * @returns {Promise<Object>} Test results
 */
export async function testUserRegistration(page) {
    const results = {
        name: 'UI - User Registration',
        passed: 0,
        failed: 0,
        errors: []
    };

    try {
        // Navigate to register page
        await page.goto('/register');
        await page.waitForLoadState('networkidle');

        // Fill registration form
        const testUsername = `testuser_${Date.now()}`;
        const testPassword = 'testpassword123';
        const testE2ePassphrase = 'e2epassphrase456';

        await page.fill('#username', testUsername);
        await page.fill('#password', testPassword);
        await page.fill('#confirm-password', testPassword);
        await page.fill('#e2e-passphrase', testE2ePassphrase);

        // Submit form
        await page.click('button[type="submit"]');

        // Wait for navigation or response
        try {
            await page.waitForURL('/chats', { timeout: 5000 });
            results.passed++;
            console.log('✓ User registration: Successfully registered and redirected to chats');
        } catch (timeoutError) {
            // Check if there's an error message on the page
            const errorElement = await page.$('#error-message');
            if (errorElement && await errorElement.isVisible()) {
                const errorText = await errorElement.textContent();
                if (errorText.includes('already exists')) {
                    // Try with a different username
                    const newUsername = `testuser_${Date.now()}_${Math.random().toString(36).substr(2, 9)}`;
                    await page.fill('#username', newUsername);
                    await page.click('button[type="submit"]');
                    
                    try {
                        await page.waitForURL('/chats', { timeout: 5000 });
                        results.passed++;
                        console.log('✓ User registration: Successfully registered with alternative username');
                    } catch (retryError) {
                        results.failed++;
                        results.errors.push('Registration failed even with unique username');
                    }
                } else {
                    results.failed++;
                    results.errors.push(`Registration failed with error: ${errorText}`);
                }
            } else {
                results.failed++;
                results.errors.push('Registration form submission timed out');
            }
        }

        // Verify we're on the correct page after registration
        const currentUrl = page.url();
        if (currentUrl.includes('/chats')) {
            results.passed++;
            console.log('✓ Post-registration redirect: Successfully redirected to chat selection');
        } else {
            results.failed++;
            results.errors.push(`Unexpected redirect after registration: ${currentUrl}`);
        }

        // Check for username display on chats page
        const usernameElement = await page.$('[data-username]');
        if (usernameElement) {
            const displayedUsername = await usernameElement.getAttribute('data-username');
            if (displayedUsername) {
                results.passed++;
                console.log('✓ Username persistence: Username correctly displayed after registration');
            } else {
                results.failed++;
                results.errors.push('Username not displayed on chats page');
            }
        } else {
            results.failed++;
            results.errors.push('Username element not found on chats page');
        }

    } catch (error) {
        results.failed++;
        results.errors.push(`Registration test error: ${error.message}`);
        console.error('✗ Registration test error:', error);
    }

    return results;
}

/**
 * Test user login through the UI.
 * @param {Object} page - Playwright page object
 * @returns {Promise<Object>} Test results
 */
export async function testUserLogin(page) {
    const results = {
        name: 'UI - User Login',
        passed: 0,
        failed: 0,
        errors: []
    };

    try {
        // First, create a test user by registering (prerequisite)
        const testUsername = `logintest_${Date.now()}`;
        const testPassword = 'loginpassword123';
        const testE2ePassphrase = 'logine2epassphrase456';

        // Register user first
        await page.goto('/register');
        await page.waitForLoadState('networkidle');

        await page.fill('#username', testUsername);
        await page.fill('#password', testPassword);
        await page.fill('#confirm-password', testPassword);
        await page.fill('#e2e-passphrase', testE2ePassphrase);
        await page.click('button[type="submit"]');

        // Wait for registration to complete
        await page.waitForURL('/chats', { timeout: 5000 });

        // Now logout to test login
        await page.click('a[href="/logout"]');
        await page.waitForURL('/login', { timeout: 3000 });

        results.passed++;
        console.log('✓ User logout: Successfully logged out after registration');

        // Now test login
        await page.fill('#username', testUsername);
        await page.fill('#password', testPassword);
        await page.click('button[type="submit"]');

        // Wait for login to complete
        try {
            await page.waitForURL('/chats', { timeout: 5000 });
            results.passed++;
            console.log('✓ User login: Successfully logged in with correct credentials');
        } catch (loginError) {
            results.failed++;
            results.errors.push('Login failed with correct credentials');
        }

        // Verify we're on the chats page
        const currentUrl = page.url();
        if (currentUrl.includes('/chats')) {
            results.passed++;
            console.log('✓ Post-login redirect: Successfully redirected to chat selection');
        } else {
            results.failed++;
            results.errors.push(`Unexpected redirect after login: ${currentUrl}`);
        }

        // Test invalid login
        await page.goto('/logout');
        await page.waitForURL('/login', { timeout: 3000 });

        await page.fill('#username', testUsername);
        await page.fill('#password', 'wrongpassword');
        await page.click('button[type="submit"]');

        // Should remain on login page
        await page.waitForTimeout(2000); // Give time for any redirect
        const urlAfterBadLogin = page.url();
        if (urlAfterBadLogin.includes('/login')) {
            results.passed++;
            console.log('✓ Invalid login rejection: Correctly rejected invalid credentials');
        } else {
            results.failed++;
            results.errors.push('Invalid credentials were accepted');
        }

    } catch (error) {
        results.failed++;
        results.errors.push(`Login test error: ${error.message}`);
        console.error('✗ Login test error:', error);
    }

    return results;
}

/**
 * Test user logout through the UI.
 * @param {Object} page - Playwright page object
 * @returns {Promise<Object>} Test results
 */
export async function testUserLogout(page) {
    const results = {
        name: 'UI - User Logout',
        passed: 0,
        failed: 0,
        errors: []
    };

    try {
        // First, create and login a test user
        const testUsername = `logouttest_${Date.now()}`;
        const testPassword = 'logoutpassword123';
        const testE2ePassphrase = 'logoute2epassphrase456';

        // Register user
        await page.goto('/register');
        await page.waitForLoadState('networkidle');

        await page.fill('#username', testUsername);
        await page.fill('#password', testPassword);
        await page.fill('#confirm-password', testPassword);
        await page.fill('#e2e-passphrase', testE2ePassphrase);
        await page.click('button[type="submit"]');

        // Wait for registration to complete
        await page.waitForURL('/chats', { timeout: 5000 });

        results.passed++;
        console.log('✓ Pre-logout setup: User successfully registered and logged in');

        // Test logout functionality
        const logoutButton = await page.$('a[href="/logout"]');
        if (logoutButton) {
            results.passed++;
            console.log('✓ Logout button presence: Logout button found on chats page');
        } else {
            results.failed++;
            results.errors.push('Logout button not found on chats page');
            return results;
        }

        // Click logout
        await page.click('a[href="/logout"]');

        // Wait for redirect to login page
        try {
            await page.waitForURL('/login', { timeout: 3000 });
            results.passed++;
            console.log('✓ Logout redirect: Successfully redirected to login page');
        } catch (redirectError) {
            results.failed++;
            results.errors.push('Logout did not redirect to login page');
        }

        // Verify session is cleared by trying to access protected route
        await page.goto('/chats');
        try {
            await page.waitForURL('/login', { timeout: 3000 });
            results.passed++;
            console.log('✓ Session invalidation: Protected route correctly redirects to login');
        } catch (sessionError) {
            results.failed++;
            results.errors.push('Session not properly cleared after logout');
        }

        // Verify login form is present after logout
        const loginForm = await page.$('#login-form');
        if (loginForm) {
            results.passed++;
            console.log('✓ Login form availability: Login form present after logout');
        } else {
            results.failed++;
            results.errors.push('Login form not found after logout');
        }

    } catch (error) {
        results.failed++;
        results.errors.push(`Logout test error: ${error.message}`);
        console.error('✗ Logout test error:', error);
    }

    return results;
}

/**
 * Run all UI tests.
 * @param {Object} page - Playwright page object
 * @returns {Promise<Object>} Combined test results
 */
export async function runAllUITests(page) {
    const results = {
        name: 'UI Integration Tests',
        passed: 0,
        failed: 0,
        errors: [],
        testResults: []
    };

    try {
        console.log('Starting UI Integration Tests...');

        // Run registration test
        const registrationResults = await testUserRegistration(page);
        results.testResults.push(registrationResults);
        results.passed += registrationResults.passed;
        results.failed += registrationResults.failed;
        results.errors.push(...registrationResults.errors);

        // Run login test
        const loginResults = await testUserLogin(page);
        results.testResults.push(loginResults);
        results.passed += loginResults.passed;
        results.failed += loginResults.failed;
        results.errors.push(...loginResults.errors);

        // Run logout test
        const logoutResults = await testUserLogout(page);
        results.testResults.push(logoutResults);
        results.passed += logoutResults.passed;
        results.failed += logoutResults.failed;
        results.errors.push(...logoutResults.errors);

        console.log(`UI Tests completed: ${results.passed} passed, ${results.failed} failed`);

    } catch (error) {
        results.failed++;
        results.errors.push(`UI test suite error: ${error.message}`);
        console.error('✗ UI test suite error:', error);
    }

    return results;
}
