import { describe, it, expect } from 'vitest';
import * as cryptoUtils from '@crypto/utils.js';

describe('User Crypto Operations', () => {
  it('should generate deterministic key pair from same passphrase and salt', () => {
    const salt = cryptoUtils.generateSalt();
    const kp1 = cryptoUtils.deriveKeyPairFromPassphrase('test-pass', salt);
    const kp2 = cryptoUtils.deriveKeyPairFromPassphrase('test-pass', salt);
    expect(cryptoUtils.bytesToHex(kp1.publicKey)).toBe(cryptoUtils.bytesToHex(kp2.publicKey));
    expect(cryptoUtils.bytesToHex(kp1.privateKey)).toBe(cryptoUtils.bytesToHex(kp2.privateKey));
  });

  it('should generate different key pairs for different passphrases', () => {
    const salt = cryptoUtils.generateSalt();
    const kp1 = cryptoUtils.deriveKeyPairFromPassphrase('pass1', salt);
    const kp2 = cryptoUtils.deriveKeyPairFromPassphrase('pass2', salt);
    expect(cryptoUtils.bytesToHex(kp1.publicKey)).not.toBe(cryptoUtils.bytesToHex(kp2.publicKey));
  });

  it('should generate different key pairs for different salts', () => {
    const kp1 = cryptoUtils.deriveKeyPairFromPassphrase('same', cryptoUtils.generateSalt());
    const kp2 = cryptoUtils.deriveKeyPairFromPassphrase('same', cryptoUtils.generateSalt());
    expect(cryptoUtils.bytesToHex(kp1.publicKey)).not.toBe(cryptoUtils.bytesToHex(kp2.publicKey));
  });

  it('should create valid public key bundle', () => {
    const salt = cryptoUtils.generateSalt();
    const kp = cryptoUtils.deriveKeyPairFromPassphrase('bundletest', salt);
    const bundle = cryptoUtils.createPublicKeyBundle(kp);
    expect(bundle.identity_key).toBeTruthy();
    expect(bundle.identity_key).toBe(cryptoUtils.bytesToHex(kp.publicKey));
  });

  it('should accept salt as hex string', () => {
    const saltBytes = cryptoUtils.generateSalt();
    const saltHex = cryptoUtils.bytesToHex(saltBytes);
    const kp1 = cryptoUtils.deriveKeyPairFromPassphrase('test', saltBytes);
    const kp2 = cryptoUtils.deriveKeyPairFromPassphrase('test', saltHex);
    expect(cryptoUtils.bytesToHex(kp1.publicKey)).toBe(cryptoUtils.bytesToHex(kp2.publicKey));
  });

  it('should accept salt as ArrayBuffer', () => {
    const saltBytes = cryptoUtils.generateSalt();
    const saltBuffer = saltBytes.buffer;
    const kp1 = cryptoUtils.deriveKeyPairFromPassphrase('test', saltBytes);
    const kp2 = cryptoUtils.deriveKeyPairFromPassphrase('test', saltBuffer);
    expect(cryptoUtils.bytesToHex(kp1.publicKey)).toBe(cryptoUtils.bytesToHex(kp2.publicKey));
  });

  it('should throw on invalid salt type', () => {
    expect(() => cryptoUtils.deriveKeyPairFromPassphrase('test', 12345)).toThrow('Invalid salt');
    expect(() => cryptoUtils.deriveKeyPairFromPassphrase('test', null)).toThrow();
  });

  it('arrayBufferToBase64 and base64ToArrayBuffer should be inverse', () => {
    const original = new Uint8Array([1, 2, 3, 4, 5, 100, 200, 255]);
    const b64 = cryptoUtils.arrayBufferToBase64(original);
    const restored = new Uint8Array(cryptoUtils.base64ToArrayBuffer(b64));
    expect(Array.from(restored)).toEqual(Array.from(original));
  });

  it('should handle empty array in base64 conversion', () => {
    const empty = new Uint8Array(0);
    const b64 = cryptoUtils.arrayBufferToBase64(empty);
    const restored = new Uint8Array(cryptoUtils.base64ToArrayBuffer(b64));
    expect(restored.length).toBe(0);
  });
});