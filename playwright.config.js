// @ts-check
const { defineConfig, devices } = require('@playwright/test');

module.exports = defineConfig({
  testDir: './tests',
  /* Configure test execution */
  fullyParallel: false, // Run tests sequentially by default
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 2 : 0,
  workers: 1, // Use single worker to ensure sequential execution
  reporter: 'html',
  
  /*  Global timeout settings */
  timeout: 60000, // Default 60 second timeout per test
  expect: {
    timeout: 10000, // 10 second timeout for expects
  },
  
  use: {
    baseURL: 'http://127.0.0.1:9090',
    trace: 'on-first-retry',
    screenshot: 'only-on-failure',
    video: 'retain-on-failure',
    actionTimeout: 15000, // 15 second timeout for actions
    navigationTimeout: 30000, // 30 second timeout for navigation
  },

  /* Configure projects */
  projects: [
    {
      name: 'setup',
      testMatch: /auth\.spec\.js/,
      fullyParallel: false,
    },
    {
      name: 'direct-chat',
      testMatch: /direct-chat\.spec\.js/,
      dependencies: ['setup'],
      fullyParallel: false,
    },
    {
      name: 'group-chat',
      testMatch: /group-chat\.spec\.js/,
      dependencies: ['setup'],
      fullyParallel: false,
    },
    {
      name: 'system-tests',
      testMatch: /system-tests\.spec\.js/,
      dependencies: ['setup'],
      fullyParallel: false,
      timeout: 300000, // 5 minute timeout for system tests project
    },
  ],

  /* Run your Flask server before starting the tests */
  webServer: {
    command: 'python app.py',
    url: 'http://127.0.0.1:9090',
    reuseExistingServer: !process.env.CI,
    timeout: 120 * 1000,
    stdout: 'ignore',
    stderr: 'pipe',
  },
});