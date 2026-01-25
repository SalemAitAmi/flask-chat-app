import { describe, it, expect } from 'vitest';
import * as cryptoUtils from '@crypto/utils.js';
import * as ed25519 from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha512';

ed25519.etc.sha512Sync = (...m) => sha512(ed25519.etc.concatBytes(...m));

function benchmark(fn, iterations = 5) {
  const times = [];
  for (let i = 0; i < iterations; i++) {
    const start = performance.now();
    fn();
    times.push(performance.now() - start);
  }
  return { avg: times.reduce((a, b) => a + b, 0) / times.length, min: Math.min(...times), max: Math.max(...times) };
}

describe('Performance Benchmarks', () => {
  it('deriveKeyPairFromPassphrase should complete in reasonable time', () => {
    const salt = cryptoUtils.generateSalt();
    const result = benchmark(() => cryptoUtils.deriveKeyPairFromPassphrase('test', salt), 3);
    expect(result.avg).toBeLessThan(5000); // 5s max
    console.log(`deriveKeyPairFromPassphrase: avg=${result.avg.toFixed(2)}ms`);
  });

  it('generateSignedPreKey should complete in reasonable time', () => {
    const sigPriv = ed25519.utils.randomPrivateKey();
    let keyId = 1;
    const result = benchmark(() => cryptoUtils.generateSignedPreKey('test', sigPriv, keyId++), 3);
    expect(result.avg).toBeLessThan(5000);
    console.log(`generateSignedPreKey: avg=${result.avg.toFixed(2)}ms`);
  });

  it('generateOneTimePreKeys batch=10 should complete in reasonable time', () => {
    let startId = 1;
    const result = benchmark(() => { cryptoUtils.generateOneTimePreKeys('test', startId, 10); startId += 10; }, 3);
    expect(result.avg).toBeLessThan(30000);
    console.log(`generateOneTimePreKeys(10): avg=${result.avg.toFixed(2)}ms`);
  });

  it('verifySignedPreKey should be fast', () => {
    const sigPriv = ed25519.utils.randomPrivateKey();
    const sigPub = ed25519.getPublicKey(sigPriv);
    const signed = cryptoUtils.generateSignedPreKey('test', sigPriv, 1);
    const bundle = { key_id: signed.keyId, public_key: cryptoUtils.bytesToHex(signed.publicKey), signature: cryptoUtils.bytesToHex(signed.signature), timestamp: signed.timestamp };
    const result = benchmark(() => cryptoUtils.verifySignedPreKey(bundle, sigPub), 10);
    expect(result.avg).toBeLessThan(100);
    console.log(`verifySignedPreKey: avg=${result.avg.toFixed(2)}ms`);
  });
});