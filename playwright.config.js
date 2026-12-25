import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: './tests/e2e',
  fullyParallel: false,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 2 : 0,
  workers: 1,
  reporter: 'html',
  timeout: 90000,
  expect: { timeout: 15000 },
  globalSetup: './tests/e2e/global-setup.js',
  use: {
    baseURL: 'http://127.0.0.1:9090',
    trace: 'on-first-retry',
    screenshot: 'only-on-failure',
    actionTimeout: 15000,
    navigationTimeout: 30000
  },
  projects: [
    { name: 'auth', testDir: './tests/e2e/auth' },
    { name: 'direct-chat', testDir: './tests/e2e/direct-chat' },
    { name: 'group-chat', testDir: './tests/e2e/group-chat' }
  ],
  webServer: {
    command: 'python app.py --test_db',
    url: 'http://127.0.0.1:9090',
    reuseExistingServer: false, // !process.env.CI,
    timeout: 120 * 1000,
    stdout: 'ignore',
    stderr: 'pipe'
  }
});