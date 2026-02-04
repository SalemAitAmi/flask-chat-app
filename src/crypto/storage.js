/**
 * IndexedDB-backed storage for E2E crypto materials.
 *
 * Everything persistent (pre-keys, passphrase) lives in IndexedDB,
 * keyed per-user so multiple accounts stay isolated.
 *
 * Only the "current user" session marker uses sessionStorage.
 *
 * On logout we clear sessionStorage but keep IndexedDB intact so
 * that pre-keys and the passphrase survive across sessions.
 *
 * @module crypto/storage
 */

const DB_NAME = 'e2e-crypto-store';
const DB_VERSION = 3;
const STORE = {
  SIGNED: 'signedPreKeys',
  ONETIME: 'oneTimePreKeys',
  META: 'metadata'
};
const USER_KEY = 'e2e_current_user';

let _db = null;
let _dbPromise = null;

function openDB() {
  if (_db) return Promise.resolve(_db);
  if (_dbPromise) return _dbPromise;
  _dbPromise = new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = (e) => {
      const db = e.target.result;
      for (const name of Object.values(STORE)) {
        if (db.objectStoreNames.contains(name)) db.deleteObjectStore(name);
      }
      db.createObjectStore(STORE.SIGNED, { keyPath: 'id' });
      db.createObjectStore(STORE.ONETIME, { keyPath: 'id' });
      db.createObjectStore(STORE.META, { keyPath: 'id' });
    };
    req.onsuccess = () => { _db = req.result; resolve(_db); };
    req.onerror = () => { _dbPromise = null; reject(req.error); };
  });
  return _dbPromise;
}

function op(storeName, mode, fn) {
  return openDB().then(db => new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, mode);
    const s = tx.objectStore(storeName);
    const r = fn(s);
    if (r) { r.onsuccess = () => resolve(r.result); r.onerror = () => reject(r.error); }
    else { tx.oncomplete = () => resolve(); tx.onerror = () => reject(tx.error); }
  }));
}

function cid(user, keyId) { return `${user}:${keyId}`; }

function requireUser(explicit) {
  const u = explicit || getCurrentUser();
  if (!u) throw new Error('[Storage] No user context – call setCurrentUser first');
  return u;
}

// ── User context (sessionStorage — session-scoped) ──

export function setCurrentUser(username) {
  if (username) sessionStorage.setItem(USER_KEY, username);
  else sessionStorage.removeItem(USER_KEY);
}

export function getCurrentUser() {
  return sessionStorage.getItem(USER_KEY);
}

// ── Passphrase (IndexedDB — persists across sessions, per-user) ──

export async function storePassphrase(passphrase, username) {
  if (!passphrase) return;
  const user = requireUser(username);
  await op(STORE.META, 'readwrite', s =>
    s.put({ id: `passphrase:${user}`, value: passphrase, username: user })
  );
}

export async function getStoredPassphrase(username) {
  const user = requireUser(username);
  try {
    const rec = await op(STORE.META, 'readonly', s => s.get(`passphrase:${user}`));
    return rec?.value ?? null;
  } catch { return null; }
}

export async function clearStoredPassphrase(username) {
  try {
    const user = username || getCurrentUser();
    if (!user) return;
    await op(STORE.META, 'readwrite', s => s.delete(`passphrase:${user}`));
  } catch (e) { console.error('[Storage] clearStoredPassphrase:', e); }
}

// ── Pre-key storage (IndexedDB, per-user) ──

export async function storeSignedPreKey(keyId, privateKeyHex, username) {
  const user = requireUser(username);
  await op(STORE.SIGNED, 'readwrite', s =>
    s.put({ id: cid(user, keyId), keyId: Number(keyId), privateKey: privateKeyHex, username: user })
  );
}

export async function storeOneTimePreKey(keyId, privateKeyHex, username) {
  const user = requireUser(username);
  await op(STORE.ONETIME, 'readwrite', s =>
    s.put({ id: cid(user, keyId), keyId: Number(keyId), privateKey: privateKeyHex, username: user })
  );
}

export async function storePreKeysLocally(signedPreKey, oneTimePreKeys, bytesToHexFn, username) {
  const user = requireUser(username);
  if (signedPreKey) {
    const hex = typeof signedPreKey.privateKey === 'string'
      ? signedPreKey.privateKey : bytesToHexFn(signedPreKey.privateKey);
    await storeSignedPreKey(signedPreKey.keyId, hex, user);
  }
  if (oneTimePreKeys) {
    for (const k of oneTimePreKeys) {
      const hex = typeof k.privateKey === 'string'
        ? k.privateKey : bytesToHexFn(k.privateKey);
      await storeOneTimePreKey(k.keyId, hex, user);
    }
  }
}

export async function getStoredPrivateKey(type, keyId, hexToBytesFn, username) {
  if (keyId == null) return null;
  const user = requireUser(username);
  const store = type === 'signed' ? STORE.SIGNED : STORE.ONETIME;
  try {
    const rec = await op(store, 'readonly', s => s.get(cid(user, keyId)));
    return rec?.privateKey ? hexToBytesFn(rec.privateKey) : null;
  } catch (e) {
    console.error(`[Storage] get ${type} key ${keyId}:`, e);
    return null;
  }
}

export async function removeUsedOneTimeKey(keyId, username) {
  const user = requireUser(username);
  try { await op(STORE.ONETIME, 'readwrite', s => s.delete(cid(user, keyId))); }
  catch (e) { console.error(`[Storage] remove OTK ${keyId}:`, e); }
}

// ── Cleanup ──

async function deleteByUser(storeName, user) {
  const db = await openDB();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, 'readwrite');
    const store = tx.objectStore(storeName);
    const req = store.openCursor();
    req.onsuccess = (e) => {
      const cur = e.target.result;
      if (cur) { if (cur.value.username === user) cur.delete(); cur.continue(); }
      else resolve();
    };
    req.onerror = () => reject(req.error);
  });
}

export async function clearUserPreKeys(username) {
  const user = requireUser(username);
  await deleteByUser(STORE.SIGNED, user);
  await deleteByUser(STORE.ONETIME, user);
}

/** Logout: clear session marker only. Pre-keys + passphrase persist. */
export function clearSessionData() {
  setCurrentUser(null);
}

/** Full wipe for a user (account deletion). */
export async function clearAllStorage(username) {
  const user = username || getCurrentUser();
  setCurrentUser(null);
  if (user) {
    await clearUserPreKeys(user);
    await clearStoredPassphrase(user);
  }
}

// ── Queries ──

export async function hasStoredPreKeys(username) {
  const user = requireUser(username);
  try {
    const db = await openDB();
    return new Promise((resolve) => {
      const tx = db.transaction(STORE.SIGNED, 'readonly');
      const req = tx.objectStore(STORE.SIGNED).openCursor();
      req.onsuccess = (e) => {
        const cur = e.target.result;
        if (!cur) resolve(false);
        else if (cur.value.username === user) resolve(true);
        else cur.continue();
      };
      req.onerror = () => resolve(false);
    });
  } catch { return false; }
}

export async function debugStorageContents() {
  const user = getCurrentUser();
  console.group('[Storage] Debug');
  console.log('Current user:', user || '(none)');
  console.log('Passphrase stored:', !!(user && await getStoredPassphrase(user)));
  try {
    const db = await openDB();
    for (const [label, name] of Object.entries(STORE)) {
      if (name === STORE.META) continue;
      const items = await new Promise(r => {
        const tx = db.transaction(name, 'readonly');
        const req = tx.objectStore(name).getAll();
        req.onsuccess = () => r(req.result);
        req.onerror = () => r([]);
      });
      const mine = user ? items.filter(i => i.username === user) : [];
      console.log(`${label}: ${mine.length} user / ${items.length} total`);
    }
  } catch (e) { console.log('IDB unavailable:', e.message); }
  console.groupEnd();
}

/** Reset module-level DB singleton (for tests only). */
export function _resetForTests() {
  if (_db) { try { _db.close(); } catch {} }
  _db = null;
  _dbPromise = null;
}