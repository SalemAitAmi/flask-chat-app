/**
 * IndexedDB keystore (KEY-LIFECYCLE.md §2). No record ever holds an unwrapped
 * seed, and the passphrase/login password are never stored:
 *
 *   <user>:seed-password         seed under HKDF(PBKDF2(login password, salt), "SeedWrap", user)
 *   <user>:seed-session:<tab>    seed under a random per-tab key kept only in that tab's
 *                                sessionStorage ("e2e_unlock:<user>"); enables reloads
 *
 * Namespacing by username is NOT access control: any script of this origin (and any
 * person with devtools on this browser profile) can read every record.
 * See docs/CLIENT-DELIVERY-AND-SHARED-BROWSERS.md §2.
 * @module crypto/keystore/keystore
 */
import { bytesToHex, hexToBytes } from '../primitives/encoding.js';
import { stretchPassphrase, derive } from '../primitives/kdf.js';
import { seal, open } from '../primitives/aead.js';
import { randomBytes } from '../primitives/random.js';

const DB_NAME = 'e2e-keystore';
const DB_VERSION = 1;
const STORE = 'records';
const LEGACY_DB_NAMES = ['e2e-crypto-store'];   // v1: plaintext passphrases
const SESSION_USER_KEY = 'e2e_current_user';
const UNLOCK_PREFIX = 'e2e_unlock:';

let _db = null;
let _opening = null;

function openDB() {
  if (_db) return Promise.resolve(_db);
  if (_opening) return _opening;
  _opening = new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = (e) => {
      const db = e.target.result;
      if (!db.objectStoreNames.contains(STORE)) db.createObjectStore(STORE, { keyPath: 'id' });
    };
    req.onsuccess = () => {
      _db = req.result;
      _db.onversionchange = () => { _db.close(); _db = null; _opening = null; };
      resolve(_db);
    };
    req.onerror = () => { _opening = null; reject(req.error); };
  });
  return _opening;
}

async function withStore(mode, fn) {
  const db = await openDB();
  return new Promise((resolve, reject) => {
    const req = fn(db.transaction(STORE, mode).objectStore(STORE));
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

const getRecord = (id) => withStore('readonly', s => s.get(id));
const putRecord = (rec) => withStore('readwrite', s => s.put(rec));
const deleteRecord = (id) => withStore('readwrite', s => s.delete(id));
const allRecords = async () => (await withStore('readonly', s => s.getAll())) || [];

const passwordRecordId = (u) => `${u}:seed-password`;
const sessionRecordPrefix = (u) => `${u}:seed-session:`;
const aad = (u, kind) => `keystore|${u}|${kind}`;

function requireUser(username) {
  if (!username || typeof username !== 'string') throw new Error('[keystore] username required');
  return username;
}
function requireSeed(seed) {
  if (!(seed instanceof Uint8Array) || seed.length !== 32) throw new TypeError('seed must be 32 bytes');
}
function passwordKey(password, salt, username) {
  return derive(stretchPassphrase(password, salt), 'SeedWrap', username);
}

// ── Session marker (sessionStorage; tab-scoped, not a secret) ──
export function setSessionUser(username) { sessionStorage.setItem(SESSION_USER_KEY, username); }
export function getSessionUser() { return sessionStorage.getItem(SESSION_USER_KEY); }
export function clearSessionUser() { sessionStorage.removeItem(SESSION_USER_KEY); }

// ── At rest: seed wrapped under the login password ──
export async function storePasswordWrappedSeed(username, seed, password) {
  requireUser(username);
  requireSeed(seed);
  const salt = randomBytes(16);
  const { nonce, ciphertext } = seal(passwordKey(password, salt, username), seed, aad(username, 'password'));
  await putRecord({ id: passwordRecordId(username), salt: bytesToHex(salt), nonce: bytesToHex(nonce),
                    ct: bytesToHex(ciphertext), storedAt: Date.now() });
}

export async function hasPasswordWrappedSeed(username) {
  return !!(await getRecord(passwordRecordId(requireUser(username))));
}

/** @returns {Promise<Uint8Array|null>} null when absent or the password is wrong. */
export async function unwrapPasswordWrappedSeed(username, password) {
  const rec = await getRecord(passwordRecordId(requireUser(username)));
  if (!rec || !password) return null;
  try {
    return open(passwordKey(password, hexToBytes(rec.salt), username), hexToBytes(rec.nonce), hexToBytes(rec.ct), aad(username, 'password'));
  } catch {
    return null;
  }
}

export async function clearPasswordWrappedSeed(username) { await deleteRecord(passwordRecordId(requireUser(username))); }

// ── Per-tab session unlock (survives reloads, not tab closure or logout) ──
function readUnlock(username) {
  try { return JSON.parse(sessionStorage.getItem(UNLOCK_PREFIX + username)); } catch { return null; }
}

export async function openSession(username, seed) {
  requireUser(username);
  requireSeed(seed);
  const previous = readUnlock(username);
  const tab = bytesToHex(randomBytes(8));
  const key = randomBytes(32);
  const { nonce, ciphertext } = seal(key, seed, aad(username, 'session'));
  await putRecord({ id: sessionRecordPrefix(username) + tab, nonce: bytesToHex(nonce), ct: bytesToHex(ciphertext), storedAt: Date.now() });
  sessionStorage.setItem(UNLOCK_PREFIX + username, JSON.stringify({ tab, key: bytesToHex(key) }));
  if (previous?.tab) await deleteRecord(sessionRecordPrefix(username) + previous.tab);
}

export async function loadSessionSeed(username) {
  const unlock = readUnlock(requireUser(username));
  if (!unlock?.tab || !unlock?.key) return null;
  const rec = await getRecord(sessionRecordPrefix(username) + unlock.tab);
  if (!rec) return null;
  try { return open(hexToBytes(unlock.key), hexToBytes(rec.nonce), hexToBytes(rec.ct), aad(username, 'session')); }
  catch { return null; }
}

/** Logout: remove the unlock key of this tab and every session copy of the user (all tabs). */
export async function closeSessions(username) {
  requireUser(username);
  sessionStorage.removeItem(UNLOCK_PREFIX + username);
  for (const rec of await allRecords()) if (rec.id.startsWith(sessionRecordPrefix(username))) await deleteRecord(rec.id);
}

/** "Forget this device": remove every record of the user. */
export async function clearUserData(username) {
  requireUser(username);
  sessionStorage.removeItem(UNLOCK_PREFIX + username);
  for (const rec of await allRecords()) if (rec.id.startsWith(`${username}:`)) await deleteRecord(rec.id);
}

/** Remove plaintext material written by earlier versions (v1 passphrase DB, v2 `<user>:identity-seed`). */
export async function purgeLegacyStorage() {
  for (const name of LEGACY_DB_NAMES) {
    await new Promise((resolve) => {
      try {
        const r = indexedDB.deleteDatabase(name);
        r.onsuccess = r.onerror = r.onblocked = () => resolve();
      } catch { resolve(); }
    });
  }
  for (const rec of await allRecords()) if (rec.id.endsWith(':identity-seed')) await deleteRecord(rec.id);
}

// ── Test hooks ──
export const _allRecordsForTests = allRecords;
export const _putRawForTests = putRecord;

export function _resetForTests() {
  if (_db) { try { _db.close(); } catch { /* ignore */ } }
  _db = null;
  _opening = null;
}

export async function _deleteDatabase() {
  _resetForTests();
  await new Promise((resolve, reject) => {
    const req = indexedDB.deleteDatabase(DB_NAME);
    req.onsuccess = () => resolve();
    req.onerror = () => reject(req.error);
  });
}