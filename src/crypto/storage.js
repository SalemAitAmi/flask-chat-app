/**
 * IndexedDB-backed storage for E2E crypto materials.
 * 
 * Uses per-user object stores for complete isolation:
 * - `user:{username}:signed` - Signed pre-keys
 * - `user:{username}:onetime` - One-time pre-keys  
 * - `user:{username}:meta` - Passphrase and other metadata
 *
 * This ensures users cannot access each other's key material and
 * prevents any possibility of key overwrites between users.
 *
 * @module crypto/storage
 */

const DB_NAME = 'e2e-crypto-store';
const DB_VERSION = 4; // Increment for schema change
const USER_KEY = 'e2e_current_user';

let _db = null;
let _dbPromise = null;

// Track which user stores have been created
const _createdStores = new Set();

function getStoreNames(username) {
  return {
    signed: `user:${username}:signed`,
    onetime: `user:${username}:onetime`,
    meta: `user:${username}:meta`
  };
}

function openDB() {
  if (_db) return Promise.resolve(_db);
  if (_dbPromise) return _dbPromise;
  
  _dbPromise = new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    
    req.onupgradeneeded = (e) => {
      const db = e.target.result;
      // We don't create stores here - they're created dynamically per-user
      // But we need to handle migration from old schema
      
      // Delete old shared stores if they exist
      const oldStores = ['signedPreKeys', 'oneTimePreKeys', 'metadata', 'userData'];
      for (const name of oldStores) {
        if (db.objectStoreNames.contains(name)) {
          db.deleteObjectStore(name);
        }
      }
    };
    
    req.onsuccess = () => {
      _db = req.result;
      resolve(_db);
    };
    
    req.onerror = () => {
      _dbPromise = null;
      reject(req.error);
    };
  });
  
  return _dbPromise;
}

/**
 * Ensure user-specific stores exist. Creates them if needed via version upgrade.
 */
async function ensureUserStores(username) {
  if (!username) throw new Error('[Storage] Username required');
  
  const stores = getStoreNames(username);
  const storeKey = `${username}`;
  
  // Check if we've already created these stores in this session
  if (_createdStores.has(storeKey)) {
    return;
  }
  
  const db = await openDB();
  
  // Check if stores already exist
  const allExist = Object.values(stores).every(name => 
    db.objectStoreNames.contains(name)
  );
  
  if (allExist) {
    _createdStores.add(storeKey);
    return;
  }
  
  // Need to create stores - requires version upgrade
  const currentVersion = db.version;
  db.close();
  _db = null;
  _dbPromise = null;
  
  await new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, currentVersion + 1);
    
    req.onupgradeneeded = (e) => {
      const upgradeDb = e.target.result;
      for (const storeName of Object.values(stores)) {
        if (!upgradeDb.objectStoreNames.contains(storeName)) {
          upgradeDb.createObjectStore(storeName, { keyPath: 'id' });
        }
      }
    };
    
    req.onsuccess = () => {
      _db = req.result;
      _createdStores.add(storeKey);
      resolve();
    };
    
    req.onerror = () => reject(req.error);
  });
}

async function op(storeName, mode, fn) {
  const db = await openDB();
  
  // Verify store exists
  if (!db.objectStoreNames.contains(storeName)) {
    throw new Error(`[Storage] Store ${storeName} does not exist`);
  }
  
  return new Promise((resolve, reject) => {
    try {
      const tx = db.transaction(storeName, mode);
      const store = tx.objectStore(storeName);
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

// ── Passphrase (IndexedDB — persists across sessions, per-user store) ──

export async function storePassphrase(passphrase, username) {
  if (!passphrase) return;
  const user = requireUser(username);
  await ensureUserStores(user);
  const stores = getStoreNames(user);
  await op(stores.meta, 'readwrite', s =>
    s.put({ id: 'passphrase', value: passphrase })
  );
}

export async function getStoredPassphrase(username) {
  const user = requireUser(username);
  try {
    await ensureUserStores(user);
    const stores = getStoreNames(user);
    const rec = await op(stores.meta, 'readonly', s => s.get('passphrase'));
    return rec?.value ?? null;
  } catch {
    return null;
  }
}

export async function clearStoredPassphrase(username) {
  try {
    const user = username || getCurrentUser();
    if (!user) return;
    await ensureUserStores(user);
    const stores = getStoreNames(user);
    await op(stores.meta, 'readwrite', s => s.delete('passphrase'));
  } catch (e) {
    console.error('[Storage] clearStoredPassphrase:', e);
  }
}

// ── Pre-key storage (IndexedDB, per-user stores) ──

export async function storeSignedPreKey(keyId, privateKeyHex, username) {
  const user = requireUser(username);
  await ensureUserStores(user);
  const stores = getStoreNames(user);
  await op(stores.signed, 'readwrite', s =>
    s.put({ id: Number(keyId), keyId: Number(keyId), privateKey: privateKeyHex })
  );
}

export async function storeOneTimePreKey(keyId, privateKeyHex, username) {
  const user = requireUser(username);
  await ensureUserStores(user);
  const stores = getStoreNames(user);
  await op(stores.onetime, 'readwrite', s =>
    s.put({ id: Number(keyId), keyId: Number(keyId), privateKey: privateKeyHex })
  );
}

export async function storePreKeysLocally(signedPreKey, oneTimePreKeys, bytesToHexFn, username) {
  const user = requireUser(username);
  await ensureUserStores(user);
  
  if (signedPreKey) {
    const hex = typeof signedPreKey.privateKey === 'string'
      ? signedPreKey.privateKey : bytesToHexFn(signedPreKey.privateKey);
    await storeSignedPreKey(signedPreKey.keyId, hex, user);
  }
  
  if (oneTimePreKeys && oneTimePreKeys.length > 0) {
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
  
  try {
    await ensureUserStores(user);
    const stores = getStoreNames(user);
    const storeName = type === 'signed' ? stores.signed : stores.onetime;
    const rec = await op(storeName, 'readonly', s => s.get(Number(keyId)));
    return rec?.privateKey ? hexToBytesFn(rec.privateKey) : null;
  } catch (e) {
    console.error(`[Storage] get ${type} key ${keyId}:`, e);
    return null;
  }
}

export async function removeUsedOneTimeKey(keyId, username) {
  const user = requireUser(username);
  try {
    await ensureUserStores(user);
    const stores = getStoreNames(user);
    await op(stores.onetime, 'readwrite', s => s.delete(Number(keyId)));
  } catch (e) {
    console.error(`[Storage] remove OTK ${keyId}:`, e);
  }
}

// ── Query helpers ──

export async function getOneTimePreKeyCount(username) {
  const user = requireUser(username);
  try {
    await ensureUserStores(user);
    const stores = getStoreNames(user);
    return await op(stores.onetime, 'readonly', s => s.count());
  } catch {
    return 0;
  }
}

export async function getStoredKeyIds(type, username) {
  const user = requireUser(username);
  try {
    await ensureUserStores(user);
    const stores = getStoreNames(user);
    const storeName = type === 'signed' ? stores.signed : stores.onetime;
    const all = await op(storeName, 'readonly', s => s.getAll());
    return (all || []).map(r => r.keyId);
  } catch {
    return [];
  }
}

export async function hasStoredPreKeys(username) {
  const user = requireUser(username);
  try {
    await ensureUserStores(user);
    const stores = getStoreNames(user);
    const count = await op(stores.signed, 'readonly', s => s.count());
    return count > 0;
  } catch {
    return false;
  }
}

// ── Cleanup ──

export async function clearUserPreKeys(username) {
  const user = requireUser(username);
  try {
    await ensureUserStores(user);
    const stores = getStoreNames(user);
    await op(stores.signed, 'readwrite', s => s.clear());
    await op(stores.onetime, 'readwrite', s => s.clear());
  } catch (e) {
    console.error('[Storage] clearUserPreKeys:', e);
  }
}

/** Logout: clear session marker only. Pre-keys + passphrase persist in user's stores. */
export function clearSessionData() {
  setCurrentUser(null);
}

/** Full wipe for a user (account deletion). */
export async function clearAllStorage(username) {
  const user = username || getCurrentUser();
  setCurrentUser(null);
  
  if (user) {
    try {
      await ensureUserStores(user);
      const stores = getStoreNames(user);
      await op(stores.signed, 'readwrite', s => s.clear());
      await op(stores.onetime, 'readwrite', s => s.clear());
      await op(stores.meta, 'readwrite', s => s.clear());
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
    console.log('All stores:', Array.from(db.objectStoreNames));
    
    if (user) {
      await ensureUserStores(user);
      const stores = getStoreNames(user);
      
      const passphrase = await getStoredPassphrase(user);
      console.log('Passphrase stored:', !!passphrase);
      
      const signedCount = await op(stores.signed, 'readonly', s => s.count());
      const otCount = await op(stores.onetime, 'readonly', s => s.count());
      console.log(`Signed pre-keys: ${signedCount}`);
      console.log(`One-time pre-keys: ${otCount}`);
      
      if (signedCount > 0) {
        const signedIds = await getStoredKeyIds('signed', user);
        console.log('Signed key IDs:', signedIds);
      }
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
  _createdStores.clear();
}

/** 
 * Delete all IndexedDB data (for tests only). 
 * Call this only when you need a completely fresh database.
 */
export async function _deleteDatabase() {
  if (_db) {
    try { _db.close(); } catch {}
  }
  _db = null;
  _dbPromise = null;
  _createdStores.clear();
  
  await new Promise((resolve, reject) => {
    const req = indexedDB.deleteDatabase(DB_NAME);
    req.onsuccess = () => resolve();
    req.onerror = () => reject(req.error);
  });
}