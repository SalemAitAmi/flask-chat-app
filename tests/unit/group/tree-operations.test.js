import { describe, it, expect } from 'vitest';
import { RatchetTree } from '@crypto/group/tree.js';
import { dhKeyPair } from '@crypto/primitives/keys.js';
import { randomBytes } from '@crypto/primitives/random.js';

const meta = (owner) => ({ owner, signingKey: 'ab'.repeat(32), keyRef: { type: 'otpk', id: 1 } });
const pub = () => dhKeyPair(randomBytes(32)).publicKey;

describe('RatchetTree operations', () => {
  it('adds leaves left-to-right, blanking direct paths', () => {
    const t = new RatchetTree('g');
    expect(t.addLeaf(meta('a'), pub())).toBe(0);
    expect(t.addLeaf(meta('b'), pub())).toBe(1);
    expect(t.width).toBe(3); expect(t.isBlank(1)).toBe(true);
    t.setKeys(1, dhKeyPair(randomBytes(32)));
    expect(t.addLeaf(meta('c'), pub())).toBe(2);
    expect(t.width).toBe(5);
    expect(t.isBlank(3)).toBe(true);                 // new root is blank
    expect(t.isBlank(1)).toBe(false);                // untouched subtree keeps its key
    expect(t.members()).toEqual(['a', 'b', 'c']);
  });
  it('growing the tree blanks ancestors whose subtree changed', () => {
    const t = new RatchetTree('g');
    ['a', 'b', 'c'].forEach(n => t.addLeaf(meta(n), pub()));
    t.setKeys(3, dhKeyPair(randomBytes(32)));        // root of 3 leaves
    t.addLeaf(meta('d'), pub());                     // width 7, node 3 is still root but its subtree grew
    expect(t.isBlank(3)).toBe(true);
  });
  it('blankLeaf clears the leaf and its path; slot is reused by the next add', () => {
    const t = new RatchetTree('g');
    ['a', 'b', 'c', 'd'].forEach(n => t.addLeaf(meta(n), pub()));
    [1, 3, 5].forEach(i => t.setKeys(i, dhKeyPair(randomBytes(32))));
    t.blankLeaf(1);
    expect(t.findLeaf('b')).toBe(-1);
    expect(t.isBlank(2) && t.isBlank(1) && t.isBlank(3)).toBe(true);
    expect(t.isBlank(5)).toBe(false);
    expect(t.addLeaf(meta('e'), pub())).toBe(1);
  });
  it('resolution expands blank nodes to covering non-blank nodes', () => {
    const t = new RatchetTree('g');
    ['a', 'b', 'c', 'd'].forEach(n => t.addLeaf(meta(n), pub()));
    expect(t.resolution(3)).toEqual([0, 2, 4, 6]);
    t.setKeys(1, dhKeyPair(randomBytes(32)));
    expect(t.resolution(3)).toEqual([1, 4, 6]);
    t.blankLeaf(3);
    expect(t.resolution(5)).toEqual([4]);
  });
  it('public serialization never contains private keys and hashes deterministically', () => {
    const t = new RatchetTree('g');
    ['a', 'b'].forEach(n => t.addLeaf(meta(n), pub()));
    t.setKeys(1, dhKeyPair(randomBytes(32)));
    const json = JSON.stringify(t.serializePublic());
    expect(json).not.toContain('privateKey');
    const copy = RatchetTree.fromPublic(t.serializePublic());
    expect(copy.hash()).toBe(t.hash());
    expect(copy.hasPrivate(1)).toBe(false);
    expect(t.clone().hash()).toBe(t.hash());
  });
});