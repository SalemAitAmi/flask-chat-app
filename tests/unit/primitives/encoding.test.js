import { describe, it, expect } from 'vitest';
import { bytesToBase64, base64ToBytes, bytesEqual, toBytes, bytesToHex, HEX32 } from '@crypto/primitives/encoding.js';

describe('primitives/encoding', () => {
  it('base64 round-trips arbitrary bytes', () => {
    const input = new Uint8Array([0, 1, 2, 127, 128, 255, 9, 200]);
    expect(base64ToBytes(bytesToBase64(input))).toEqual(input);
    expect(base64ToBytes(bytesToBase64(new Uint8Array(0))).length).toBe(0);
  });
  it('bytesEqual compares content, not identity', () => {
    expect(bytesEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2]))).toBe(true);
    expect(bytesEqual(new Uint8Array([1, 2]), new Uint8Array([1, 3]))).toBe(false);
    expect(bytesEqual(new Uint8Array([1]), new Uint8Array([1, 2]))).toBe(false);
  });
  it('toBytes accepts Uint8Array, ArrayBuffer, views and hex', () => {
    const u8 = new Uint8Array([10, 11]);
    expect(toBytes(u8)).toBe(u8);
    expect(toBytes(u8.buffer)).toEqual(u8);
    expect(toBytes(bytesToHex(u8))).toEqual(u8);
    expect(() => toBytes(42)).toThrow(TypeError);
  });
  it('HEX32 matches exactly 32-byte lowercase hex', () => {
    expect(HEX32.test('ab'.repeat(32))).toBe(true);
    expect(HEX32.test('AB'.repeat(32))).toBe(false);
    expect(HEX32.test('ab'.repeat(31))).toBe(false);
  });
});