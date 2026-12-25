import { describe, it, expect } from 'vitest';
import { stretchPassphrase, derive, PASSPHRASE_KDF } from '@crypto/primitives/kdf.js';
import { bytesToHex } from '@crypto/primitives/encoding.js';
import { randomBytes } from '@crypto/primitives/random.js';

describe('primitives/kdf', () => {
  it('stretchPassphrase is deterministic and salt-sensitive', () => {
    const salt = randomBytes(32);
    const a = stretchPassphrase('correct horse', salt);
    expect(a.length).toBe(PASSPHRASE_KDF.outputLength);
    expect(bytesToHex(stretchPassphrase('correct horse', salt))).toBe(bytesToHex(a));
    expect(bytesToHex(stretchPassphrase('correct horse', randomBytes(32)))).not.toBe(bytesToHex(a));
    expect(bytesToHex(stretchPassphrase('correct horsf', salt))).not.toBe(bytesToHex(a));
  });
  it('stretchPassphrase rejects empty passphrase and short salt', () => {
    expect(() => stretchPassphrase('', randomBytes(32))).toThrow(TypeError);
    expect(() => stretchPassphrase('x', randomBytes(8))).toThrow(TypeError);
  });
  it('derive separates labels and contexts', () => {
    const ikm = randomBytes(32);
    const a = derive(ikm, 'A', 'ctx');
    expect(bytesToHex(derive(ikm, 'A', 'ctx'))).toBe(bytesToHex(a));
    expect(bytesToHex(derive(ikm, 'B', 'ctx'))).not.toBe(bytesToHex(a));
    expect(bytesToHex(derive(ikm, 'A', 'ctx2'))).not.toBe(bytesToHex(a));
    expect(derive(ikm, 'A', '', 64).length).toBe(64);
    expect(() => derive(ikm, '')).toThrow(TypeError);
  });
});