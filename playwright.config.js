import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: './tests/e2e',
  fullyParallel: false,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 2 : 0,
  workers: 1,
  reporter: 'html',

  timeout: 60000,
  expect: {
    timeout: 10000,
  },

  use: {
    baseURL: 'http://127.0.0.1:9090',
    trace: 'on-first-retry',
    screenshot: 'only-on-failure',
    video: 'retain-on-failure',
    actionTimeout: 15000,
    navigationTimeout: 30000,
  },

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
  ],

  webServer: {
    command: 'python app.py',
    url: 'http://127.0.0.1:9090',
    reuseExistingServer: !process.env.CI,
    timeout: 120 * 1000,
    stdout: 'ignore',
    stderr: 'pipe',
  },
});