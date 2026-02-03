/**
 * IndexedDB-backed storage for E2E crypto materials.
 * Replaces localStorage for pre-key private materials.
 * Passphrase uses sessionStorage (session-scoped for security).
 * @module crypto/storage
 */

const DB_NAME = 'e2e-crypto-store';
const DB_VERSION = 1;
const STORES = { SIGNED: 'signedPreKeys', ONETIME: 'oneTimePreKeys' };
const PASSPHRASE_KEY = 'e2e_passphrase';

let dbInstance = null;
let dbOpening = null;

async function getDB() {
  if (dbInstance) return dbInstance;
  if (dbOpening) return dbOpening;
  dbOpening = new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = (e) => {
      const db = e.target.result;
      for (const name of Object.values(STORES)) {
        if (!db.objectStoreNames.contains(name)) {
          db.createObjectStore(name, { keyPath: 'keyId' });
        }
      }
    };
    req.onsuccess = () => { dbInstance = req.result; resolve(dbInstance); };
    req.onerror = () => { dbOpening = null; reject(req.error); };
  });
  return dbOpening;
}

function idbOp(storeName, mode, fn) {
  return getDB().then(db => new Promise((resolve, reject) => {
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
  }));
}

// ── Pre-key storage (IndexedDB) ──

export async function storeSignedPreKey(keyId, privateKeyHex) {
  await idbOp(STORES.SIGNED, 'readwrite', s => s.put({ keyId: Number(keyId), privateKey: privateKeyHex }));
}

export async function storeOneTimePreKey(keyId, privateKeyHex) {
  await idbOp(STORES.ONETIME, 'readwrite', s => s.put({ keyId: Number(keyId), privateKey: privateKeyHex }));
}

export async function storePreKeysLocally(signedPreKey, oneTimePreKeys, bytesToHexFn) {
  if (signedPreKey) {
    await storeSignedPreKey(signedPreKey.keyId, bytesToHexFn(signedPreKey.privateKey));
  }
  if (oneTimePreKeys) {
    for (const key of oneTimePreKeys) {
      await storeOneTimePreKey(key.keyId, bytesToHexFn(key.privateKey));
    }
  }
}

export async function getStoredPrivateKey(type, keyId, hexToBytesFn) {
  if (keyId === undefined || keyId === null) return null;
  const storeName = type === 'signed' ? STORES.SIGNED : STORES.ONETIME;
  try {
    const record = await idbOp(storeName, 'readonly', s => s.get(Number(keyId)));
    return record?.privateKey ? hexToBytesFn(record.privateKey) : null;
  } catch (e) {
    console.error(`[Storage] Failed to get ${type} key ${keyId}:`, e);
    return null;
  }
}

export async function removeUsedOneTimeKey(keyId) {
  try {
    await idbOp(STORES.ONETIME, 'readwrite', s => s.delete(Number(keyId)));
  } catch (e) {
    console.error(`[Storage] Failed to remove one-time key ${keyId}:`, e);
  }
}

export async function clearStoredPreKeys() {
  try {
    const db = await getDB();
    const tx = db.transaction(Object.values(STORES), 'readwrite');
    for (const name of Object.values(STORES)) tx.objectStore(name).clear();
    await new Promise((res, rej) => { tx.oncomplete = res; tx.onerror = rej; });
  } catch (e) { console.error('[Storage] Failed to clear pre-keys:', e); }
}

// ── Passphrase storage (sessionStorage) ──

export function getStoredPassphrase() {
  return sessionStorage.getItem(PASSPHRASE_KEY);
}

export function storePassphrase(passphrase) {
  sessionStorage.setItem(PASSPHRASE_KEY, passphrase);
}

export function clearStoredPassphrase() {
  sessionStorage.removeItem(PASSPHRASE_KEY);
}

// ── Migration from localStorage ──

export async function migrateFromLocalStorage() {
  let migrated = false;

  // Migrate pre-keys from old unified format: localStorage['e2e_prekeys']
  // Old format: {"signed": {"keyId": N, "privateKey": "hex"}, "oneTime": {"1": "hex", "2": "hex"}}
  const oldPreKeys = localStorage.getItem('e2e_prekeys');
  if (oldPreKeys) {
    try {
      const data = JSON.parse(oldPreKeys);
      if (data.signed?.privateKey) {
        await storeSignedPreKey(data.signed.keyId, data.signed.privateKey);
        console.log('[Storage] Migrated signed pre-key', data.signed.keyId);
      }
      if (data.oneTime) {
        for (const [id, hex] of Object.entries(data.oneTime)) {
          await storeOneTimePreKey(parseInt(id), hex);
        }
        console.log('[Storage] Migrated', Object.keys(data.oneTime).length, 'one-time pre-keys');
      }
      localStorage.removeItem('e2e_prekeys');
      migrated = true;
    } catch (e) {
      console.error('[Storage] Pre-key migration failed:', e);
    }
  }

  // Migrate passphrase from localStorage to sessionStorage
  const oldPassphrase = localStorage.getItem('e2e_passphrase');
  if (oldPassphrase) {
    sessionStorage.setItem(PASSPHRASE_KEY, oldPassphrase);
    localStorage.removeItem('e2e_passphrase');
    console.log('[Storage] Migrated passphrase to sessionStorage');
    migrated = true;
  }

  if (migrated) console.log('[Storage] Migration from localStorage complete');
  return migrated;
}

// ── Full cleanup ──

export async function clearAllStorage() {
  clearStoredPassphrase();
  await clearStoredPreKeys();
  // Clean up any remaining localStorage artifacts
  localStorage.removeItem('e2e_prekeys');
  localStorage.removeItem('e2e_passphrase');
}

export async function hasStoredPreKeys() {
  try {
    const db = await getDB();
    return new Promise((resolve) => {
      const tx = db.transaction(STORES.SIGNED, 'readonly');
      const req = tx.objectStore(STORES.SIGNED).count();
      req.onsuccess = () => resolve(req.result > 0);
      req.onerror = () => resolve(false);
    });
  } catch { return false; }
}

/**
 * Debug helper: log what's currently in storage.
 */
export async function debugStorageContents() {
  try {
    const db = await getDB();
    for (const [label, name] of Object.entries(STORES)) {
      const count = await new Promise(res => {
        const tx = db.transaction(name, 'readonly');
        const req = tx.objectStore(name).count();
        req.onsuccess = () => res(req.result);
        req.onerror = () => res(-1);
      });
      console.log(`[Storage] ${label}: ${count} keys in IndexedDB`);
    }
    console.log(`[Storage] Passphrase in sessionStorage: ${!!sessionStorage.getItem(PASSPHRASE_KEY)}`);
    console.log(`[Storage] Old e2e_prekeys in localStorage: ${!!localStorage.getItem('e2e_prekeys')}`);
    console.log(`[Storage] Old e2e_passphrase in localStorage: ${!!localStorage.getItem('e2e_passphrase')}`);
  } catch (e) { console.error('[Storage] Debug failed:', e); }
}