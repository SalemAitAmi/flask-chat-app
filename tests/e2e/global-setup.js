/**
 * Global setup for Playwright E2E tests.
 * Resets the test database before each test session.
 */

import path from 'path';
import fs from 'fs';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export default async function globalSetup() {
  console.log('\n🧹 Resetting test database...');
  
  const projectRoot = path.resolve(__dirname, '../..');
  const instanceDir = path.join(projectRoot, 'instance');
  const testDbPath = path.join(instanceDir, 'test_chat_database.db');
  const testDbJournal = path.join(instanceDir, 'test_chat_database.db-journal');
  const testDbWal = path.join(instanceDir, 'test_chat_database.db-wal');
  const testDbShm = path.join(instanceDir, 'test_chat_database.db-shm');
  
  // Remove all database files
  for (const file of [testDbPath, testDbJournal, testDbWal, testDbShm]) {
    if (fs.existsSync(file)) {
      try {
        fs.unlinkSync(file);
        console.log(`✓ Removed: ${path.basename(file)}`);
      } catch (error) {
        console.error(`✗ Failed to remove ${path.basename(file)}: ${error.message}`);
      }
    }
  }
  
  console.log('✓ Test database reset complete');
  console.log('ℹ Flask app will start with --test_db flag\n');
}