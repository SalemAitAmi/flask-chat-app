import { describe, it, expect } from 'vitest';
import { DirectChatCrypto } from '@crypto/direct.js';
import * as cryptoUtils from '@crypto/utils.js';

describe('Direct Chat Encryption', () => {
  it('should compute matching shared secrets for two users', () => {
    const directCrypto = new DirectChatCrypto();
    const salt1 = cryptoUtils.generateSalt();
    const salt2 = cryptoUtils.generateSalt();
    const kp1 = cryptoUtils.deriveKeyPairFromPassphrase('pass1', salt1);
    const kp2 = cryptoUtils.deriveKeyPairFromPassphrase('pass2', salt2);

    const ss1 = directCrypto.computeSharedSecret(kp1, kp2.publicKey);
    const ss2 = directCrypto.computeSharedSecret(kp2, kp1.publicKey);
    expect(ss1.toString()).toBe(ss2.toString());
  });

  it('should derive matching master seeds', () => {
    const dc = new DirectChatCrypto();
    const salt1 = cryptoUtils.generateSalt();
    const salt2 = cryptoUtils.generateSalt();
    const kp1 = cryptoUtils.deriveKeyPairFromPassphrase('p1', salt1);
    const kp2 = cryptoUtils.deriveKeyPairFromPassphrase('p2', salt2);
    const ss1 = dc.computeSharedSecret(kp1, kp2.publicKey);
    const ss2 = dc.computeSharedSecret(kp2, kp1.publicKey);
    const nonce = cryptoUtils.generateChatNonce();
    const ms1 = dc.deriveMasterSeed(ss1, 'chat1', nonce);
    const ms2 = dc.deriveMasterSeed(ss2, 'chat1', nonce);
    expect(ms1.toString()).toBe(ms2.toString());
  });

  it('should encrypt and decrypt messages correctly', () => {
    const dc1 = new DirectChatCrypto();
    const dc2 = new DirectChatCrypto();
    const salt1 = cryptoUtils.generateSalt();
    const salt2 = cryptoUtils.generateSalt();
    const kp1 = cryptoUtils.deriveKeyPairFromPassphrase('a', salt1);
    const kp2 = cryptoUtils.deriveKeyPairFromPassphrase('b', salt2);
    const ss1 = dc1.computeSharedSecret(kp1, kp2.publicKey);
    const ss2 = dc2.computeSharedSecret(kp2, kp1.publicKey);
    const nonce = cryptoUtils.generateChatNonce();
    const ms1 = dc1.deriveMasterSeed(ss1, 'c1', nonce);
    const ms2 = dc2.deriveMasterSeed(ss2, 'c1', nonce);
    dc1.initializeConversation('c1', ms1);
    dc2.initializeConversation('c1', ms2);

    const encrypted = dc1.encryptOutboundMessage('c1', 'Hello!', 0);
    const decrypted = dc2.decryptInboundMessage('c1', encrypted);
    expect(decrypted).toBe('Hello!');
  });

  it('should detect tampered messages', () => {
    const dc1 = new DirectChatCrypto();
    const dc2 = new DirectChatCrypto();
    const salt = cryptoUtils.generateSalt();
    const kp1 = cryptoUtils.deriveKeyPairFromPassphrase('x', salt);
    const kp2 = cryptoUtils.deriveKeyPairFromPassphrase('y', cryptoUtils.generateSalt());
    const ss1 = dc1.computeSharedSecret(kp1, kp2.publicKey);
    const ss2 = dc2.computeSharedSecret(kp2, kp1.publicKey);
    const nonce = cryptoUtils.generateChatNonce();
    dc1.initializeConversation('t', dc1.deriveMasterSeed(ss1, 't', nonce));
    dc2.initializeConversation('t', dc2.deriveMasterSeed(ss2, 't', nonce));

    const enc = dc1.encryptOutboundMessage('t', 'Test', 0);
    const tampered = { ...enc, ciphertext: enc.ciphertext.slice(0, -1) + 'X' };
    expect(() => dc2.decryptInboundMessage('t', tampered)).toThrow();
  });

  it('should handle multiple message exchange with counters', () => {
    const alice = new DirectChatCrypto();
    const bob = new DirectChatCrypto();
    const s1 = cryptoUtils.generateSalt();
    const s2 = cryptoUtils.generateSalt();
    const kpA = cryptoUtils.deriveKeyPairFromPassphrase('alice', s1);
    const kpB = cryptoUtils.deriveKeyPairFromPassphrase('bob', s2);
    const ssA = alice.computeSharedSecret(kpA, kpB.publicKey);
    const ssB = bob.computeSharedSecret(kpB, kpA.publicKey);
    const nonce = cryptoUtils.generateChatNonce();
    alice.initializeConversation('ab', alice.deriveMasterSeed(ssA, 'ab', nonce));
    bob.initializeConversation('ab', bob.deriveMasterSeed(ssB, 'ab', nonce));

    const messages = ['Hi!', 'Hello!', 'How?', 'Fine!', 'Great!'];
    messages.forEach((msg, i) => {
      const sender = i % 2 === 0 ? alice : bob;
      const receiver = i % 2 === 0 ? bob : alice;
      const enc = sender.encryptOutboundMessage('ab', msg, i);
      const dec = receiver.decryptInboundMessage('ab', enc);
      expect(dec).toBe(msg);
    });
  });
});

describe('Passphrase Validation', () => {
  it('should validate correct passphrase', () => {
    const dc = new DirectChatCrypto();
    const salt = cryptoUtils.generateSalt();
    const kp = cryptoUtils.deriveKeyPairFromPassphrase('correct', salt);
    const bundle = cryptoUtils.createPublicKeyBundle(kp);
    expect(dc.validatePassphraseWithPublicKey('correct', salt, bundle)).toBe(true);
  });

  it('should reject wrong passphrase', () => {
    const dc = new DirectChatCrypto();
    const salt = cryptoUtils.generateSalt();
    const kp = cryptoUtils.deriveKeyPairFromPassphrase('correct', salt);
    const bundle = cryptoUtils.createPublicKeyBundle(kp);
    expect(dc.validatePassphraseWithPublicKey('wrong', salt, bundle)).toBe(false);
  });
});