/**
 * Error types shared by the crypto sub-modules. UI code matches on `code`.
 * @module crypto/errors
 */
export class CryptoError extends Error {
  constructor(message, code = 'CRYPTO') { super(message); this.name = 'CryptoError'; this.code = code; }
}
export class AeadError extends CryptoError {
  constructor(message = 'AEAD authentication failed') { super(message, 'AEAD'); this.name = 'AeadError'; }
}
/** `code` is 'ENVELOPE' or 'EPOCH_UNAVAILABLE' (message from an epoch this member cannot read). */
export class EnvelopeError extends CryptoError {
  constructor(message, code = 'ENVELOPE') { super(message, code); this.name = 'EnvelopeError'; }
}
export class CommitError extends CryptoError {
  constructor(message) { super(message, 'COMMIT'); this.name = 'CommitError'; }
}