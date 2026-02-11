/**
 * IndexedDB-backed storage for E2E crypto materials.
 * 
 * Uses a FIXED schema with a single store, using composite keys
 * that include the username for complete isolation:
 * - key format: `${username}:${type}:${id}`
 * 
 * This eliminates dynamic schema upgrades that caused VersionError
 * when multiple tabs/users were active simultaneously.
 *
 * @module crypto/storage
 */

const DB_NAME = 'e2e-crypto-store';
const DB_VERSION = 1; // Fixed version - schema never changes
const STORE_NAME = 'keystore'; // Single store for everything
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
      // Create single store if it doesn't exist
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME, { keyPath: 'id' });
      }
      // Remove old per-user dynamic stores if migrating
      const toDelete = [];
      for (const name of db.objectStoreNames) {
        if (name !== STORE_NAME) toDelete.push(name);
      }
      for (const name of toDelete) {
        db.deleteObjectStore(name);
      }
    };

    req.onsuccess = () => {
      _db = req.result;
      // Handle unexpected version changes from other tabs
      _db.onversionchange = () => {
        _db.close();
        _db = null;
        _dbPromise = null;
      };
      resolve(_db);
    };

    req.onerror = () => {
      _dbPromise = null;
      reject(req.error);
    };

    req.onblocked = () => {
      console.warn('[Storage] DB open blocked - another tab may hold an old version');
    };
  });

  return _dbPromise;
}

function makeKey(username, type, id) {
  return `${username}:${type}:${id}`;
}

async function op(mode, fn) {
  const db = await openDB();
  return new Promise((resolve, reject) => {
    try {
      const tx = db.transaction(STORE_NAME, mode);
      const store = tx.objectStore(STORE_NAME);
      const req = fn(store);
      if (req) {
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error);
      } else {
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
      }
    } catch (e) {
      reject(e);
    }
  });
}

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

// ── Passphrase ──

export async function storePassphrase(passphrase, username) {
  if (!passphrase) return;
  const user = requireUser(username);
  await op('readwrite', s =>
    s.put({ id: makeKey(user, 'meta', 'passphrase'), value: passphrase })
  );
}

export async function getStoredPassphrase(username) {
  try {
    const user = requireUser(username);
    const rec = await op('readonly', s => s.get(makeKey(user, 'meta', 'passphrase')));
    return rec?.value ?? null;
  } catch {
    return null;
  }
}

export async function clearStoredPassphrase(username) {
  try {
    const user = username || getCurrentUser();
    if (!user) return;
    await op('readwrite', s => s.delete(makeKey(user, 'meta', 'passphrase')));
  } catch (e) {
    console.error('[Storage] clearStoredPassphrase:', e);
  }
}

// ── Pre-key storage ──

export async function storeSignedPreKey(keyId, privateKeyHex, username) {
  const user = requireUser(username);
  await op('readwrite', s =>
    s.put({ id: makeKey(user, 'signed', Number(keyId)), keyId: Number(keyId), privateKey: privateKeyHex })
  );
}

export async function storeOneTimePreKey(keyId, privateKeyHex, username) {
  const user = requireUser(username);
  await op('readwrite', s =>
    s.put({ id: makeKey(user, 'onetime', Number(keyId)), keyId: Number(keyId), privateKey: privateKeyHex })
  );
}

export async function storePreKeysLocally(signedPreKey, oneTimePreKeys, bytesToHexFn, username) {
  const user = requireUser(username);

  if (signedPreKey) {
    const hex = typeof signedPreKey.privateKey === 'string'
      ? signedPreKey.privateKey : bytesToHexFn(signedPreKey.privateKey);
    await storeSignedPreKey(signedPreKey.keyId, hex, user);
  }

  if (oneTimePreKeys?.length > 0) {
    for (const k of oneTimePreKeys) {
      const hex = typeof k.privateKey === 'string'
        ? k.privateKey : bytesToHexFn(k.privateKey);
      await storeOneTimePreKey(k.keyId, hex, user);
    }
  }
}

export async function getStoredPrivateKey(type, keyId, hexToBytesFn, username) {
  if (keyId == null) return null;
  try {
    const user = requireUser(username);
    const storeType = type === 'signed' ? 'signed' : 'onetime';
    const rec = await op('readonly', s => s.get(makeKey(user, storeType, Number(keyId))));
    return rec?.privateKey ? hexToBytesFn(rec.privateKey) : null;
  } catch (e) {
    console.error(`[Storage] get ${type} key ${keyId}:`, e);
    return null;
  }
}

export async function removeUsedOneTimeKey(keyId, username) {
  try {
    const user = requireUser(username);
    await op('readwrite', s => s.delete(makeKey(user, 'onetime', Number(keyId))));
  } catch (e) {
    console.error(`[Storage] remove OTK ${keyId}:`, e);
  }
}

// ── Query helpers ──

export async function getOneTimePreKeyCount(username) {
  try {
    const user = requireUser(username);
    const prefix = makeKey(user, 'onetime', '');
    const all = await op('readonly', s => s.getAll());
    return (all || []).filter(r => r.id.startsWith(prefix)).length;
  } catch {
    return 0;
  }
}

export async function getStoredKeyIds(type, username) {
  try {
    const user = requireUser(username);
    const storeType = type === 'signed' ? 'signed' : 'onetime';
    const prefix = makeKey(user, storeType, '');
    const all = await op('readonly', s => s.getAll());
    return (all || [])
      .filter(r => r.id.startsWith(prefix))
      .map(r => r.keyId);
  } catch {
    return [];
  }
}

export async function hasStoredPreKeys(username) {
  try {
    const user = requireUser(username);
    const prefix = makeKey(user, 'signed', '');
    const all = await op('readonly', s => s.getAll());
    return (all || []).some(r => r.id.startsWith(prefix));
  } catch {
    return false;
  }
}

// ── Cleanup ──

export async function clearUserPreKeys(username) {
  try {
    const user = requireUser(username);
    const all = await op('readonly', s => s.getAll());
    const signedPrefix = makeKey(user, 'signed', '');
    const onetimePrefix = makeKey(user, 'onetime', '');
    const toDelete = (all || [])
      .filter(r => r.id.startsWith(signedPrefix) || r.id.startsWith(onetimePrefix))
      .map(r => r.id);
    for (const id of toDelete) {
      await op('readwrite', s => s.delete(id));
    }
  } catch (e) {
    console.error('[Storage] clearUserPreKeys:', e);
  }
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
    try {
      const all = await op('readonly', s => s.getAll());
      const prefix = `${user}:`;
      const toDelete = (all || []).filter(r => r.id.startsWith(prefix)).map(r => r.id);
      for (const id of toDelete) {
        await op('readwrite', s => s.delete(id));
      }
    } catch (e) {
      console.error('[Storage] clearAllStorage:', e);
    }
  }
}

// ── Debug ──

export async function debugStorageContents() {
  const user = getCurrentUser();
  console.group('[Storage] Debug');
  console.log('Current user:', user || '(none)');
  try {
    const db = await openDB();
    console.log('DB version:', db.version);
    if (user) {
      const passphrase = await getStoredPassphrase(user);
      console.log('Passphrase stored:', !!passphrase);
      const signedIds = await getStoredKeyIds('signed', user);
      const otCount = await getOneTimePreKeyCount(user);
      console.log(`Signed pre-keys: ${signedIds.length}`, signedIds);
      console.log(`One-time pre-keys: ${otCount}`);
    }
  } catch (e) {
    console.log('Error:', e.message);
  }
  console.groupEnd();
}

/** Reset module-level state (for tests only). Does NOT delete IndexedDB data. */
export function _resetForTests() {
  if (_db) {
    try { _db.close(); } catch {}
  }
  _db = null;
  _dbPromise = null;
}

/**
 * Delete all IndexedDB data (for tests only).
 */
export async function _deleteDatabase() {
  if (_db) {
    try { _db.close(); } catch {}
  }
  _db = null;
  _dbPromise = null;

  await new Promise((resolve, reject) => {
    const req = indexedDB.deleteDatabase(DB_NAME);
    req.onsuccess = () => resolve();
    req.onerror = () => reject(req.error);
  });
}