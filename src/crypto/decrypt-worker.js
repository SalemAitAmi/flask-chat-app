/**
 * Web Worker for batch message decryption.
 * Handles direct (HKDF chain) and group (pre-derived key) decryption.
 * @module crypto/decrypt-worker
 */

import { hkdf } from '@noble/hashes/hkdf';
import { chacha20poly1305 } from '@noble/ciphers/chacha';
import { sha256 } from '@noble/hashes/sha256';

const P = '🔓 [DecryptWorker]';
const log = (...a) => console.log(`%c${P}`, 'color: #06b6d4; font-weight: bold', ...a);
const logOk = (...a) => console.log(`%c${P} ✓`, 'color: #22c55e; font-weight: bold', ...a);
const logErr = (...a) => console.error(`%c${P} ✗`, 'color: #ef4444; font-weight: bold', ...a);

function b64ToBytes(b64) {
  const bin = atob(b64);
  const arr = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
  return arr;
}

function hkdfDeriveKey(ikm, salt, info, len = 32) {
  return hkdf(sha256, ikm, salt, info, len);
}

/**
 * Optimized batch key derivation for direct messages.
 * Computes HKDF chain forward once instead of from scratch per message.
 */
function deriveDirectMessageKeys(masterSeed, counters) {
  const sorted = [...new Set(counters)].sort((a, b) => a - b);
  const keys = new Map();
  const chainSalt = new TextEncoder().encode('chain update');
  const msgSalt = new TextEncoder().encode('message key');
  let chainKey = masterSeed;
  let step = 0;

  for (const counter of sorted) {
    while (step < counter) {
      chainKey = hkdfDeriveKey(chainKey, chainSalt, `chain${step}`);
      step++;
    }
    keys.set(counter, hkdfDeriveKey(chainKey, msgSalt, `msg${counter}`));
  }
  return keys;
}

function decryptChacha(ciphertextB64, nonceB64, messageKey, adString) {
  const ciphertext = b64ToBytes(ciphertextB64);
  const nonce = b64ToBytes(nonceB64);
  const ad = new TextEncoder().encode(adString);
  const plaintext = new Uint8Array(ciphertext.length - 16);
  chacha20poly1305(messageKey, nonce).decrypt(ciphertext, plaintext, ad);
  return new TextDecoder().decode(plaintext);
}

function processDirectBatch(messages, masterSeed, conversationId) {
  const parsed = [];
  for (let i = 0; i < messages.length; i++) {
    try {
      const enc = JSON.parse(messages[i].message);
      parsed.push({ index: i, enc, counter: enc.counter });
    } catch {
      parsed.push({ index: i, enc: null, error: 'Invalid message format' });
    }
  }

  const validCounters = parsed.filter(p => p.enc && p.counter !== undefined).map(p => p.counter);
  const keyMap = deriveDirectMessageKeys(masterSeed, validCounters);
  const results = new Array(messages.length);

  for (const p of parsed) {
    if (p.error) { results[p.index] = { plaintext: null, error: p.error }; continue; }
    try {
      const key = keyMap.get(p.counter);
      if (!key) throw new Error('Key derivation failed');
      const ad = `${conversationId}:${p.counter}`;
      results[p.index] = { plaintext: decryptChacha(p.enc.ciphertext, p.enc.nonce, key, ad), error: null };
    } catch (e) {
      results[p.index] = { plaintext: null, error: e.message };
    }
  }
  return results;
}

function processGroupBatch(messages, messageKey, conversationId) {
  const results = new Array(messages.length);
  for (let i = 0; i < messages.length; i++) {
    try {
      const enc = JSON.parse(messages[i].message);
      const ad = enc.ad || `${conversationId}:${enc.counter || 0}`;
      results[i] = { plaintext: decryptChacha(enc.ciphertext, enc.nonce, messageKey, ad), error: null };
    } catch (e) {
      results[i] = { plaintext: null, error: e.message };
    }
  }
  return results;
}

self.onmessage = (e) => {
  const { type, requestId, messages, keyMaterial, conversationId, chatType } = e.data;
  const t0 = performance.now();

  try {
    if (type === 'decryptBatch') {
      log(`Decrypting ${messages.length} ${chatType} messages...`);
      let results;
      if (chatType === 'direct') {
        const seed = new Uint8Array(keyMaterial.masterSeed);
        results = processDirectBatch(messages, seed, conversationId);
      } else {
        const key = new Uint8Array(keyMaterial.messageKey);
        results = processGroupBatch(messages, key, conversationId);
      }
      logOk(`Decrypted ${messages.length} messages in ${(performance.now() - t0).toFixed(1)}ms`);
      self.postMessage({ type: 'decryptResult', requestId, results });
    } else if (type === 'decryptSingle') {
      const enc = JSON.parse(e.data.message);
      let plaintext;
      if (chatType === 'direct') {
        const seed = new Uint8Array(keyMaterial.masterSeed);
        const keyMap = deriveDirectMessageKeys(seed, [enc.counter]);
        const ad = `${conversationId}:${enc.counter}`;
        plaintext = decryptChacha(enc.ciphertext, enc.nonce, keyMap.get(enc.counter), ad);
      } else {
        const key = new Uint8Array(keyMaterial.messageKey);
        const ad = enc.ad || `${conversationId}:${enc.counter || 0}`;
        plaintext = decryptChacha(enc.ciphertext, enc.nonce, key, ad);
      }
      self.postMessage({ type: 'decryptSingleResult', requestId, plaintext });
    } else if (type === 'ping') {
      self.postMessage({ type: 'pong', requestId });
    }
  } catch (error) {
    logErr(`Failed: ${error.message}`);
    self.postMessage({ type: 'error', requestId, error: error.message });
  }
};

log('Worker initialized and ready');