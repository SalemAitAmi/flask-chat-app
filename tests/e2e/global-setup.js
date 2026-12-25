/**
 * Reset the TEST database before each Playwright run without deleting files
 * (a running server keeps the SQLite file open; unlinking fails with EBUSY on Windows).
 * `reset_db.py --test` is hard-coded to instance/test_chat_database.db.
 */
import path from 'path';
import { spawnSync } from 'child_process';
import { fileURLToPath } from 'url';

const BASE_URL = 'http://127.0.0.1:9090';

async function assertServerIsInTestMode() {
  let data = null;
  try {
    const resp = await fetch(`${BASE_URL}/api/health`);
    data = await resp.json();
  } catch {
    return;   // not running yet: Playwright starts `python app.py --test_db` itself
  }
  if (!data?.test_mode) {
    throw new Error(`A server on ${BASE_URL} is running WITHOUT --test_db. ` +
      'Stop it or restart it with `python app.py --test_db` before running E2E tests.');
  }
}

export default async function globalSetup() {
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
  await assertServerIsInTestMode();
  const python = process.env.PYTHON || 'python';
  const r = spawnSync(python, ['reset_db.py', '--test'], { cwd: root, encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`Test database reset failed (${python} reset_db.py --test):\n${r.stdout}\n${r.stderr}`);
  console.log(r.stdout.trim());
}