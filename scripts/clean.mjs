/**
 * Remove every build and test artefact (cross-platform; `npm run clean`).
 * Never touches instance/chat_database.db. Files that are in use (e.g. the test
 * database or app.log while the server runs) are reported and skipped.
 */
import { rmSync, existsSync } from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const targets = [
  'static',                    // vite build output
  'coverage',                       // vitest --coverage
  'playwright-report', 'test-results', 'blob-report', 'test_results',
  'node_modules', 'package-lock.json',
  '__pycache__', '.pytest_cache',
  'app.log',
  'instance/test_chat_database.db', 'instance/test_chat_database.db-journal',
  'instance/test_chat_database.db-wal', 'instance/test_chat_database.db-shm'
];

let removed = 0;
for (const rel of targets) {
  const p = path.join(root, rel);
  if (!existsSync(p)) continue;
  try {
    rmSync(p, { recursive: true, force: true });
    console.log(`removed  ${rel}`);
    removed++;
  } catch (e) {
    console.warn(`skipped  ${rel} (${e.code || e.message}) — stop the server and re-run to remove it`);
  }
}
console.log(removed ? `clean: ${removed} artefact(s) removed` : 'clean: nothing to remove');