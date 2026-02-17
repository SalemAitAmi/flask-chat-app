import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';

// ─────────────────────────────────────────────────────────────────────────────
// Worker Mock Infrastructure
//
// Web Workers don't exist in Node/jsdom. We create a mock Worker class that
// captures posted messages, runs the real worker's onmessage handler in the
// same thread, and posts results back via the captured onmessage callback.
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Creates a mock Worker class that executes the worker module's onmessage
 * handler synchronously in-process. This lets us test the full
 * manager → worker → manager round-trip without a real browser thread.
 *
 * @param {Function} workerHandler - The `self.onmessage` function from the worker module
 * @returns {class} A mock Worker constructor
 */
function createMockWorkerClass(workerHandler) {
  return class MockWorker {
    constructor() {
      this.onmessage = null;
      this.onerror = null;
      this._terminated = false;
    }

    postMessage(data) {
      if (this._terminated) return;

      // Build a fake MessageEvent
      const fakeEvent = { data };

      // Capture what the worker posts back via self.postMessage
      const originalPostMessage = globalThis.self?.postMessage;
      const capturedMessages = [];

      // Create a mock `self` for the worker
      const mockSelf = {
        postMessage: (msg) => { capturedMessages.push(msg); }
      };

      // The worker module sets `self.onmessage`. We call the handler directly
      // and intercept `self.postMessage` calls.
      const prevSelf = globalThis.self;
      try {
        // Temporarily override self.postMessage so the handler's
        // self.postMessage calls are captured
        if (globalThis.self) {
          globalThis.self.postMessage = mockSelf.postMessage;
        }

        // Call the actual worker handler
        workerHandler(fakeEvent, mockSelf.postMessage);
      } catch (err) {
        // Worker threw — send error back like a real worker would
        capturedMessages.push({
          type: 'error',
          requestId: data.requestId,
          error: err.message
        });
      } finally {
        if (prevSelf && originalPostMessage) {
          globalThis.self.postMessage = originalPostMessage;
        }
      }

      // Deliver captured messages to the manager's onmessage, async like real workers
      for (const msg of capturedMessages) {
        if (this.onmessage && !this._terminated) {
          // Use queueMicrotask to simulate async delivery
          const handler = this.onmessage;
          queueMicrotask(() => handler({ data: msg }));
        }
      }
    }

    terminate() {
      this._terminated = true;
      this.onmessage = null;
      this.onerror = null;
    }
  };
}

// ─────────────────────────────────────────────────────────────────────────────
// Import worker handler functions by re-implementing the message dispatch.
// We can't import `self.onmessage` directly since it's a side-effect
// assignment, so we import the modules and build handlers from them.
// ─────────────────────────────────────────────────────────────────────────────

// PreKey worker handler (reimplemented from prekey-worker.js's self.onmessage)
import { pbkdf2 } from '@noble/hashes/pbkdf2';
import { sha512 } from '@noble/hashes/sha512';
import { randomBytes as nobleRandomBytes } from '@noble/hashes/utils';
import { x25519 } from '@noble/curves/ed25519';
import * as ed25519 from '@noble/ed25519';

ed25519.etc.sha512Sync = (...m) => sha512(ed25519.etc.concatBytes(...m));

function prekeyGenerateKeyPair(passphrase, domain, keyId) {
  const salt = nobleRandomBytes(32);
  const domainBytes = new TextEncoder().encode(domain);
  const keyIdBytes = new Uint8Array(4);
  new DataView(keyIdBytes.buffer).setUint32(0, keyId, false);
  const tsBytes = new Uint8Array(8);
  const timestamp = Date.now();
  new DataView(tsBytes.buffer).setBigUint64(0, BigInt(timestamp), false);
  const entropy = nobleRandomBytes(16);

  const combined = new Uint8Array(salt.length + domainBytes.length + keyIdBytes.length + tsBytes.length + entropy.length);
  let o = 0;
  combined.set(salt, o); o += salt.length;
  combined.set(domainBytes, o); o += domainBytes.length;
  combined.set(keyIdBytes, o); o += keyIdBytes.length;
  combined.set(tsBytes, o); o += tsBytes.length;
  combined.set(entropy, o);

  const privateKey = pbkdf2(sha512, new TextEncoder().encode(passphrase), combined, { c: 100_000, dkLen: 32 });
  return { privateKey, publicKey: x25519.getPublicKey(privateKey), keyId, timestamp };
}

function prekeyGenerateSigned(passphrase, identityPrivateKey, keyId) {
  const pair = prekeyGenerateKeyPair(passphrase, 'E2E_SIGNED_PREKEY_v1', keyId);
  const keyIdBytes = new Uint8Array(4);
  new DataView(keyIdBytes.buffer).setUint32(0, keyId, false);
  const tsBytes = new Uint8Array(8);
  new DataView(tsBytes.buffer).setBigUint64(0, BigInt(pair.timestamp), false);
  const payload = new Uint8Array(keyIdBytes.length + pair.publicKey.length + tsBytes.length);
  payload.set(keyIdBytes);
  payload.set(pair.publicKey, keyIdBytes.length);
  payload.set(tsBytes, keyIdBytes.length + pair.publicKey.length);
  return {
    keyId, publicKey: pair.publicKey, privateKey: pair.privateKey,
    signature: ed25519.sign(payload, identityPrivateKey), timestamp: pair.timestamp
  };
}

function prekeyGenerateOTKs(passphrase, startId, count) {
  const keys = [];
  for (let i = 0; i < count; i++) {
    const pair = prekeyGenerateKeyPair(passphrase, 'E2E_ONETIME_PREKEY_v1', startId + i);
    keys.push({ keyId: startId + i, publicKey: pair.publicKey, privateKey: pair.privateKey, timestamp: pair.timestamp });
  }
  return keys;
}

function serializeKey(k) {
  return {
    keyId: k.keyId, publicKey: Array.from(k.publicKey),
    privateKey: Array.from(k.privateKey),
    signature: k.signature ? Array.from(k.signature) : undefined,
    timestamp: k.timestamp
  };
}

function prekeyWorkerHandler(e, postMessage) {
  const { type, requestId, passphrase, identityPrivateKey, startId, count, keyId } = e.data;
  switch (type) {
    case 'ping':
      postMessage({ type: 'pong', requestId });
      break;
    case 'generateSignedPreKey': {
      const key = prekeyGenerateSigned(passphrase, new Uint8Array(identityPrivateKey), keyId);
      postMessage({ type: 'signedPreKey', requestId, key: serializeKey(key) });
      break;
    }
    case 'generateOneTimePreKeys': {
      const keys = prekeyGenerateOTKs(passphrase, startId, count);
      postMessage({ type: 'oneTimePreKeys', requestId, keys: keys.map(serializeKey) });
      break;
    }
    case 'generateAllPreKeys': {
      const pk = new Uint8Array(identityPrivateKey);
      const signedKey = prekeyGenerateSigned(passphrase, pk, keyId || 1);
      const oneTimeKeys = prekeyGenerateOTKs(passphrase, startId || 1, count || 10);
      postMessage({
        type: 'allPreKeys', requestId,
        signedKey: serializeKey(signedKey),
        oneTimeKeys: oneTimeKeys.map(serializeKey)
      });
      break;
    }
    default:
      postMessage({ type: 'error', requestId, error: `Unknown: ${type}` });
  }
}

// Decrypt worker handler
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import { chacha20poly1305 } from '@noble/ciphers/chacha';

function decryptWorkerHandler(e, postMessage) {
  const { type, requestId } = e.data;
  switch (type) {
    case 'ping':
      postMessage({ type: 'pong', requestId });
      break;
    case 'decryptBatch': {
      const { messages, keyMaterial, conversationId, chatType } = e.data;
      const results = new Array(messages.length);
      for (let i = 0; i < messages.length; i++) {
        try {
          const enc = JSON.parse(messages[i].message);
          // Attempt decryption — will fail with invalid data but exercises the path
          if (chatType === 'direct') {
            const seed = new Uint8Array(keyMaterial.masterSeed);
            // Derive key
            let chainKey = seed;
            const counter = enc.counter || 0;
            for (let s = 0; s < counter; s++) {
              chainKey = hkdf(sha256, chainKey, new TextEncoder().encode('chain update'), `chain${s}`);
            }
            const msgKey = hkdf(sha256, chainKey, new TextEncoder().encode('message key'), `msg${counter}`);
            const ciphertext = Uint8Array.from(atob(enc.ciphertext), c => c.charCodeAt(0));
            const nonce = Uint8Array.from(atob(enc.nonce), c => c.charCodeAt(0));
            const ad = new TextEncoder().encode(`${conversationId}:${counter}`);
            const plaintext = new Uint8Array(ciphertext.length - 16);
            chacha20poly1305(msgKey, nonce).decrypt(ciphertext, plaintext, ad);
            results[i] = { plaintext: new TextDecoder().decode(plaintext), error: null };
          } else {
            const key = new Uint8Array(keyMaterial.messageKey);
            const ciphertext = Uint8Array.from(atob(enc.ciphertext), c => c.charCodeAt(0));
            const nonce = Uint8Array.from(atob(enc.nonce), c => c.charCodeAt(0));
            const ad = new TextEncoder().encode(`${conversationId}:${enc.counter || 0}`);
            const plaintext = new Uint8Array(ciphertext.length - 16);
            chacha20poly1305(key, nonce).decrypt(ciphertext, plaintext, ad);
            results[i] = { plaintext: new TextDecoder().decode(plaintext), error: null };
          }
        } catch (err) {
          results[i] = { plaintext: null, error: err.message };
        }
      }
      postMessage({ type: 'decryptResult', requestId, results });
      break;
    }
    default:
      postMessage({ type: 'error', requestId, error: `Unknown: ${type}` });
  }
}

// TBGDH worker handler
function tbgdhWorkerHandler(e, postMessage) {
  const { type, requestId, ...data } = e.data;
  switch (type) {
    case 'ping':
      postMessage({ type: 'pong', requestId });
      break;
    case 'computeDHBatch': {
      const results = data.operations.map(op => {
        try {
          const shared = x25519.getSharedSecret(new Uint8Array(op.privateKey), new Uint8Array(op.publicKey));
          const derived = hkdf(sha256, shared, new Uint8Array(0), op.info || 'TBGDH-intermediate', 32);
          const pub = x25519.getPublicKey(derived);
          return {
            nodeId: op.nodeId,
            sharedSecret: Array.from(shared),
            derivedKey: Array.from(derived),
            publicKey: Array.from(pub),
            error: null
          };
        } catch (err) {
          return { nodeId: op.nodeId, error: err.message };
        }
      });
      postMessage({ type: 'dhBatchResult', requestId, results });
      break;
    }
    case 'deriveGroupKey': {
      const rootSecret = x25519.getSharedSecret(
        new Uint8Array(data.privateKey), new Uint8Array(data.publicKey)
      );
      const groupKey = hkdf(sha256, rootSecret, new Uint8Array(0), 'TBGDH-group-key', 32);
      postMessage({
        type: 'groupKeyResult', requestId,
        groupKey: Array.from(groupKey),
        rootPublic: Array.from(x25519.getPublicKey(new Uint8Array(data.privateKey)))
      });
      break;
    }
    case 'computeProxyBranch': {
      const result = {};
      try {
        const priv = new Uint8Array(data.initiatorPrivate);
        if (data.signedPreKey) {
          result.signedDH = Array.from(x25519.getSharedSecret(priv, new Uint8Array(data.signedPreKey)));
        }
        if (data.oneTimePreKey) {
          result.oneTimeDH = Array.from(x25519.getSharedSecret(priv, new Uint8Array(data.oneTimePreKey)));
        }
        if (data.identityKey) {
          result.identityDH = Array.from(x25519.getSharedSecret(priv, new Uint8Array(data.identityKey)));
        }
        result.error = null;
      } catch (err) {
        result.error = err.message;
      }
      postMessage({ type: 'proxyBranchResult', requestId, memberId: data.memberId, result });
      break;
    }
    default:
      postMessage({ type: 'error', requestId, error: `Unknown: ${type}` });
  }
}

// ─────────────────────────────────────────────────────────────────────────────
// Install Worker mock before importing managers
// ─────────────────────────────────────────────────────────────────────────────

// Map from worker URL substring to handler
const workerHandlers = new Map();
workerHandlers.set('prekey-worker', prekeyWorkerHandler);
workerHandlers.set('decrypt-worker', decryptWorkerHandler);
workerHandlers.set('tbgdh-worker', tbgdhWorkerHandler);

// Global Worker mock that dispatches to the correct handler based on URL
class MockWorkerRouter {
  constructor(url) {
    this._terminated = false;
    this.onmessage = null;
    this.onerror = null;

    // Determine which handler to use based on URL
    const urlStr = typeof url === 'string' ? url : url?.href || url?.toString() || '';
    this._handler = null;
    for (const [key, handler] of workerHandlers) {
      if (urlStr.includes(key)) {
        this._handler = handler;
        break;
      }
    }
    if (!this._handler) {
      // Default: just respond to ping
      this._handler = (e, post) => {
        if (e.data.type === 'ping') post({ type: 'pong', requestId: e.data.requestId });
        else post({ type: 'error', requestId: e.data.requestId, error: 'Unknown worker' });
      };
    }
  }

  postMessage(data) {
    if (this._terminated) return;

    const capturedMessages = [];
    const postFn = (msg) => capturedMessages.push(msg);

    try {
      this._handler({ data }, postFn);
    } catch (err) {
      capturedMessages.push({ type: 'error', requestId: data.requestId, error: err.message });
    }

    for (const msg of capturedMessages) {
      if (this.onmessage && !this._terminated) {
        const handler = this.onmessage;
        // Deliver async like real workers
        Promise.resolve().then(() => {
          if (!this._terminated) handler({ data: msg });
        });
      }
    }
  }

  terminate() {
    this._terminated = true;
    this.onmessage = null;
    this.onerror = null;
  }
}

// Install global Worker mock
globalThis.Worker = MockWorkerRouter;

// Now import the managers — they will use our mock Worker
const { preKeyWorkerManager } = await import('@crypto/prekey-worker-manager.js');
const { decryptWorkerManager } = await import('@crypto/decrypt-worker-manager.js');
const { tbgdhWorkerManager } = await import('@crypto/tbgdh-worker-manager.js');
const cryptoUtils = await import('@crypto/utils.js');

// ─────────────────────────────────────────────────────────────────────────────
// PreKey Worker Manager Tests
// ─────────────────────────────────────────────────────────────────────────────

describe('PreKeyWorkerManager', () => {
  afterEach(() => {
    preKeyWorkerManager.terminate();
  });

  it('should start not ready', () => {
    expect(preKeyWorkerManager.isReady()).toBe(false);
  });

  it('should initialize successfully', async () => {
    const result = await preKeyWorkerManager.initialize();
    expect(result).toBe(true);
    expect(preKeyWorkerManager.isReady()).toBe(true);
  });

  it('should handle multiple initialize calls idempotently', async () => {
    expect(await preKeyWorkerManager.initialize()).toBe(true);
    expect(await preKeyWorkerManager.initialize()).toBe(true);
    expect(preKeyWorkerManager.isReady()).toBe(true);
  });

  it('should generate signed pre-key with valid structure', async () => {
    await preKeyWorkerManager.initialize();
    const identityPrivate = ed25519.utils.randomPrivateKey();

    const signedKey = await preKeyWorkerManager.generateSignedPreKey('test-pass', identityPrivate, 1);

    expect(signedKey).toBeDefined();
    expect(signedKey.keyId).toBe(1);
    expect(signedKey.publicKey).toBeInstanceOf(Uint8Array);
    expect(signedKey.publicKey.length).toBe(32);
    expect(signedKey.privateKey).toBeInstanceOf(Uint8Array);
    expect(signedKey.privateKey.length).toBe(32);
    expect(signedKey.signature).toBeInstanceOf(Uint8Array);
    expect(signedKey.signature.length).toBe(64);
    expect(signedKey.timestamp).toBeGreaterThan(0);
  });

  it('should generate one-time pre-keys batch', async () => {
    await preKeyWorkerManager.initialize();

    const keys = await preKeyWorkerManager.generateOneTimePreKeys('test-pass', 10, 5);

    expect(keys).toHaveLength(5);
    expect(keys[0].keyId).toBe(10);
    expect(keys[4].keyId).toBe(14);
    keys.forEach(k => {
      expect(k.publicKey).toBeInstanceOf(Uint8Array);
      expect(k.publicKey.length).toBe(32);
      expect(k.privateKey).toBeInstanceOf(Uint8Array);
      expect(k.privateKey.length).toBe(32);
    });
  });

  it('should generate unique keys in batch', async () => {
    await preKeyWorkerManager.initialize();
    const keys = await preKeyWorkerManager.generateOneTimePreKeys('test-pass', 1, 5);
    const publicKeys = new Set(keys.map(k => cryptoUtils.bytesToHex(k.publicKey)));
    expect(publicKeys.size).toBe(5);
  });

  it('should generate all pre-keys in single call', async () => {
    await preKeyWorkerManager.initialize();
    const identityPrivate = ed25519.utils.randomPrivateKey();

    const result = await preKeyWorkerManager.generateAllPreKeys('test-pass', identityPrivate, 1, 1, 3);

    expect(result.signedKey).toBeDefined();
    expect(result.signedKey.keyId).toBe(1);
    expect(result.signedKey.publicKey.length).toBe(32);
    expect(result.signedKey.signature.length).toBe(64);
    expect(result.oneTimeKeys).toHaveLength(3);
    expect(result.oneTimeKeys[0].keyId).toBe(1);
    expect(result.oneTimeKeys[2].keyId).toBe(3);
  });

  it('should terminate cleanly and set not-ready', async () => {
    await preKeyWorkerManager.initialize();
    expect(preKeyWorkerManager.isReady()).toBe(true);

    preKeyWorkerManager.terminate();

    expect(preKeyWorkerManager.isReady()).toBe(false);
    expect(preKeyWorkerManager.pending.size).toBe(0);
  });

  it('should reinitialize after terminate via ensureReady', async () => {
    await preKeyWorkerManager.initialize();
    preKeyWorkerManager.terminate();
    expect(preKeyWorkerManager.isReady()).toBe(false);

    await preKeyWorkerManager.ensureReady();
    expect(preKeyWorkerManager.isReady()).toBe(true);
  });

  it('terminate is safe to call multiple times', () => {
    preKeyWorkerManager.terminate();
    preKeyWorkerManager.terminate();
    preKeyWorkerManager.terminate();
    expect(preKeyWorkerManager.isReady()).toBe(false);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// Decrypt Worker Manager Tests
// ─────────────────────────────────────────────────────────────────────────────

describe('DecryptWorkerManager', () => {
  afterEach(() => {
    decryptWorkerManager.terminate();
  });

  it('should start not ready', () => {
    expect(decryptWorkerManager.ready).toBe(false);
  });

  it('should initialize successfully', async () => {
    const result = await decryptWorkerManager.initialize();
    expect(result).toBe(true);
    expect(decryptWorkerManager.ready).toBe(true);
  });

  it('should handle multiple initialize calls', async () => {
    expect(await decryptWorkerManager.initialize()).toBe(true);
    expect(await decryptWorkerManager.initialize()).toBe(true);
  });

  it('should process direct message batch and return results', async () => {
    await decryptWorkerManager.initialize();

    // Encrypt a real message so we can decrypt it
    const { DirectChatCrypto } = await import('@crypto/direct.js');
    const dc = new DirectChatCrypto();
    const masterSeed = nobleRandomBytes(32);
    const convId = 'test-conv-1';
    dc.initializeConversation(convId, masterSeed);

    const encrypted = dc.encryptOutboundMessage(convId, 'hello from worker test', 0);
    const messages = [{ message: JSON.stringify(encrypted) }];

    const results = await decryptWorkerManager.decryptDirectBatch(convId, messages, masterSeed);

    expect(results).toHaveLength(1);
    expect(results[0].plaintext).toBe('hello from worker test');
    expect(results[0].error).toBeNull();
  });

  it('should handle decryption errors gracefully in batch', async () => {
    await decryptWorkerManager.initialize();

    const messages = [
      { message: JSON.stringify({ ciphertext: 'invalid', nonce: 'invalid', counter: 0 }) }
    ];

    const results = await decryptWorkerManager.decryptDirectBatch(
      'conv', messages, nobleRandomBytes(32)
    );

    expect(results).toHaveLength(1);
    expect(results[0].plaintext).toBeNull();
    expect(results[0].error).toBeTruthy();
  });

  it('should handle malformed JSON in messages', async () => {
    await decryptWorkerManager.initialize();

    const messages = [{ message: 'not valid json' }];

    const results = await decryptWorkerManager.decryptDirectBatch(
      'conv', messages, nobleRandomBytes(32)
    );

    expect(results).toHaveLength(1);
    expect(results[0].error).toBeTruthy();
  });

  it('should terminate cleanly', async () => {
    await decryptWorkerManager.initialize();
    decryptWorkerManager.terminate();

    expect(decryptWorkerManager.ready).toBe(false);
    expect(decryptWorkerManager.worker).toBeNull();
    expect(decryptWorkerManager.pending.size).toBe(0);
  });

  it('should reinitialize after terminate', async () => {
    await decryptWorkerManager.initialize();
    decryptWorkerManager.terminate();

    await decryptWorkerManager.ensureReady();
    expect(decryptWorkerManager.ready).toBe(true);
  });

  it('terminate is safe to call multiple times', () => {
    decryptWorkerManager.terminate();
    decryptWorkerManager.terminate();
    expect(decryptWorkerManager.ready).toBe(false);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// TBGDH Worker Manager Tests
// ─────────────────────────────────────────────────────────────────────────────

describe('TBGDHWorkerManager', () => {
  afterEach(() => {
    tbgdhWorkerManager.terminate();
  });

  it('should start not ready', () => {
    expect(tbgdhWorkerManager.ready).toBe(false);
  });

  it('should initialize successfully', async () => {
    const result = await tbgdhWorkerManager.initialize();
    expect(result).toBe(true);
    expect(tbgdhWorkerManager.ready).toBe(true);
  });

  it('should handle multiple initialize calls', async () => {
    expect(await tbgdhWorkerManager.initialize()).toBe(true);
    expect(await tbgdhWorkerManager.initialize()).toBe(true);
  });

  it('should compute DH batch with valid keys', async () => {
    await tbgdhWorkerManager.initialize();

    const privA = nobleRandomBytes(32);
    const pubB = x25519.getPublicKey(nobleRandomBytes(32));

    const results = await tbgdhWorkerManager.computeDHBatch([
      { nodeId: 'node1', privateKey: privA, publicKey: pubB, info: 'test-info' }
    ]);

    expect(results).toHaveLength(1);
    expect(results[0].nodeId).toBe('node1');
    expect(results[0].error).toBeNull();
    expect(results[0].sharedSecret).toBeTruthy();
    expect(results[0].derivedKey).toBeTruthy();
    expect(results[0].publicKey).toBeTruthy();
    expect(results[0].sharedSecret.length).toBe(32);
    expect(results[0].derivedKey.length).toBe(32);
    expect(results[0].publicKey.length).toBe(32);
  });

  it('should compute DH batch with multiple operations', async () => {
    await tbgdhWorkerManager.initialize();

    const operations = Array.from({ length: 5 }, (_, i) => ({
      nodeId: `node${i}`,
      privateKey: nobleRandomBytes(32),
      publicKey: x25519.getPublicKey(nobleRandomBytes(32)),
      info: `info${i}`
    }));

    const results = await tbgdhWorkerManager.computeDHBatch(operations);

    expect(results).toHaveLength(5);
    results.forEach((r, i) => {
      expect(r.nodeId).toBe(`node${i}`);
      expect(r.error).toBeNull();
    });
  });

  it('should derive group key', async () => {
    await tbgdhWorkerManager.initialize();

    const privateKey = nobleRandomBytes(32);
    const publicKey = x25519.getPublicKey(nobleRandomBytes(32));

    const result = await tbgdhWorkerManager.deriveGroupKey(privateKey, publicKey);

    expect(result.groupKey).toBeInstanceOf(Uint8Array);
    expect(result.groupKey.length).toBe(32);
    expect(result.rootPublic).toBeInstanceOf(Uint8Array);
    expect(result.rootPublic.length).toBe(32);
  });

  it('should compute proxy branch with all key types', async () => {
    await tbgdhWorkerManager.initialize();

    const initiatorPriv = nobleRandomBytes(32);
    const signedPreKey = x25519.getPublicKey(nobleRandomBytes(32));
    const oneTimePreKey = x25519.getPublicKey(nobleRandomBytes(32));
    const identityKey = x25519.getPublicKey(nobleRandomBytes(32));

    const result = await tbgdhWorkerManager.computeProxyBranch(
      'member1', initiatorPriv,
      { signedPreKey, oneTimePreKey, identityKey }
    );

    expect(result.error).toBeNull();
    expect(result.signedDH).toBeTruthy();
    expect(result.oneTimeDH).toBeTruthy();
    expect(result.identityDH).toBeTruthy();
  });

  it('should compute proxy branch with partial keys', async () => {
    await tbgdhWorkerManager.initialize();

    const result = await tbgdhWorkerManager.computeProxyBranch(
      'member2', nobleRandomBytes(32),
      { signedPreKey: null, oneTimePreKey: null, identityKey: x25519.getPublicKey(nobleRandomBytes(32)) }
    );

    expect(result.error).toBeNull();
    expect(result.identityDH).toBeTruthy();
    expect(result.signedDH).toBeUndefined();
    expect(result.oneTimeDH).toBeUndefined();
  });

  it('should terminate cleanly', async () => {
    await tbgdhWorkerManager.initialize();
    tbgdhWorkerManager.terminate();

    expect(tbgdhWorkerManager.ready).toBe(false);
    expect(tbgdhWorkerManager.pending.size).toBe(0);
  });

  it('should reinitialize after terminate', async () => {
    await tbgdhWorkerManager.initialize();
    tbgdhWorkerManager.terminate();

    await tbgdhWorkerManager.ensureReady();
    expect(tbgdhWorkerManager.ready).toBe(true);
  });

  it('terminate is safe to call multiple times', () => {
    tbgdhWorkerManager.terminate();
    tbgdhWorkerManager.terminate();
    tbgdhWorkerManager.terminate();
    expect(tbgdhWorkerManager.ready).toBe(false);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// Worker Termination Safety — ensures no leaked resources
// ─────────────────────────────────────────────────────────────────────────────

describe('Worker Termination Safety', () => {
  afterEach(() => {
    preKeyWorkerManager.terminate();
    decryptWorkerManager.terminate();
    tbgdhWorkerManager.terminate();
  });

  it('all managers clear pending maps on terminate', async () => {
    await preKeyWorkerManager.initialize();
    await decryptWorkerManager.initialize();
    await tbgdhWorkerManager.initialize();

    preKeyWorkerManager.terminate();
    decryptWorkerManager.terminate();
    tbgdhWorkerManager.terminate();

    expect(preKeyWorkerManager.pending.size).toBe(0);
    expect(decryptWorkerManager.pending.size).toBe(0);
    expect(tbgdhWorkerManager.pending.size).toBe(0);
  });

  it('all managers null out worker reference on terminate', async () => {
    await preKeyWorkerManager.initialize();
    await decryptWorkerManager.initialize();
    await tbgdhWorkerManager.initialize();

    expect(preKeyWorkerManager.worker).not.toBeNull();
    expect(decryptWorkerManager.worker).not.toBeNull();
    expect(tbgdhWorkerManager.worker).not.toBeNull();

    preKeyWorkerManager.terminate();
    decryptWorkerManager.terminate();
    tbgdhWorkerManager.terminate();

    expect(preKeyWorkerManager.worker).toBeNull();
    expect(decryptWorkerManager.worker).toBeNull();
    expect(tbgdhWorkerManager.worker).toBeNull();
  });

  it('operations after terminate throw or reinitialize', async () => {
    await preKeyWorkerManager.initialize();
    preKeyWorkerManager.terminate();

    // ensureReady should reinitialize
    await preKeyWorkerManager.ensureReady();
    expect(preKeyWorkerManager.isReady()).toBe(true);

    // Operation should work after re-init
    const keys = await preKeyWorkerManager.generateOneTimePreKeys('test', 1, 2);
    expect(keys).toHaveLength(2);
  });
});