/**
 * Global setup for Playwright E2E tests.
 * Resets the test database before each test session.
 * 
 * The Flask app uses --test_db flag (cross-platform compatible)
 * to use a separate test database file.
 */

import path from 'path';
import fs from 'fs';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export default async function globalSetup() {
  console.log('\n🧹 Resetting test database...');
  
  const projectRoot = path.resolve(__dirname, '../..');
  const testDbPath = path.join(projectRoot, 'instance', 'test_chat_database.db');
  
  // Remove test database if it exists
  if (fs.existsSync(testDbPath)) {
    try {
      fs.unlinkSync(testDbPath);
      console.log(`✓ Removed test database: ${testDbPath}`);
    } catch (error) {
      console.error(`✗ Failed to remove test database: ${error.message}`);
    }
  } else {
    console.log('ℹ No existing test database found');
  }
  
  console.log('✓ Test database reset complete');
  console.log('ℹ Flask app will start with --test_db flag\n');
}
