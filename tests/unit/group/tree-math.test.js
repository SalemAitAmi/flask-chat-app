import { describe, it, expect } from 'vitest';
import { level, nodeWidth, rootIndex, leftChild, rightChild, parent, sibling, directPath, copath } from '@crypto/group/tree-math.js';

describe('tree-math (left-balanced array tree)', () => {
  it('widths and roots', () => {
    expect([1, 2, 3, 4, 5, 8].map(nodeWidth)).toEqual([1, 3, 5, 7, 9, 15]);
    expect([1, 2, 3, 4, 5, 8].map(rootIndex)).toEqual([0, 1, 3, 3, 7, 7]);
  });
  it('levels', () => { expect([0, 1, 2, 3, 7, 11].map(level)).toEqual([0, 1, 0, 2, 3, 2]); });
  it('children and parents for 3 leaves (width 5)', () => {
    expect(leftChild(3)).toBe(1); expect(rightChild(3, 3)).toBe(4);
    expect(leftChild(1)).toBe(0); expect(rightChild(1, 3)).toBe(2);
    expect([0, 2, 4, 1].map(x => parent(x, 3))).toEqual([1, 1, 3, 3]);
    expect(sibling(4, 3)).toBe(1); expect(sibling(1, 3)).toBe(4); expect(sibling(0, 3)).toBe(2);
    expect(() => parent(3, 3)).toThrow();
  });
  it('children and parents for 5 leaves (width 9)', () => {
    expect(rightChild(7, 5)).toBe(8);
    expect(parent(8, 5)).toBe(7); expect(parent(3, 5)).toBe(7); expect(sibling(8, 5)).toBe(3);
  });
  it('direct path and copath', () => {
    expect(directPath(0, 4)).toEqual([1, 3]);
    expect(copath(0, 4)).toEqual([2, 5]);
    expect(directPath(4, 3)).toEqual([3]);
    expect(copath(4, 3)).toEqual([1]);
    expect(directPath(0, 1)).toEqual([]);
  });
});