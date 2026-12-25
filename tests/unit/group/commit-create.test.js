import { describe, it, expect } from 'vitest';
import { makeGroup, makeMember, sessionFor, leafRecordFor } from '../../helpers/unit/fixtures.js';
import { bytesToHex } from '@crypto/primitives/encoding.js';

describe('create commit', () => {
  it.each([1, 2, 3, 4, 5, 7, 8, 9, 16])('all %i members derive the same epoch-0 secret', (n) => {
    const g = makeGroup(Array.from({ length: n }, (_, i) => `u${i}`));
    expect(new Set(g.sessions.map(s => bytesToHex(s.epochSecrets.get(0)))).size).toBe(1);
    expect(g.sessions.every(s => s.isReady)).toBe(true);
    expect(g.sessions[0].members).toEqual(g.members.map(m => m.username));
  });

  it('records the creator as owner for every member', () => {
    const g = makeGroup(['a', 'b', 'c']);
    expect(g.sessions.map(s => s.owner)).toEqual(['a', 'a', 'a']);
    expect(g.sessions[0].isOwner).toBe(true);
    expect(g.sessions[1].isOwner).toBe(false);
  });

  it('the creator leaf is refreshed; other leaves stay pre-key leaves', () => {
    const g = makeGroup(['a', 'b', 'c']);
    expect(g.sessions[0].needsLeafRefresh()).toBe(false);
    expect(g.sessions[1].needsLeafRefresh()).toBe(true);
    expect(g.sessions[1].myLeaf().leaf.keyRef.type).toBe('otpk');
  });

  it('members hold private keys for exactly the non-blank nodes on their own path', () => {
    const g = makeGroup(['a', 'b', 'c', 'd']);
    // Creator path [0,1,3] is fully populated.
    const creatorTree = g.sessions[0].tree;
    expect([0, 1, 3].every(i => creatorTree.hasPrivate(i))).toBe(true);
    // dave: leaf 3 = node 6, path [6,5,3]; node 5 is off the creator's path and stays blank after create.
    const t = g.sessions[3].tree;
    const path = t.directPathOf(3);
    expect(path).toEqual([6, 5, 3]);
    expect(t.isBlank(5)).toBe(true);
    for (const i of path) expect(t.hasPrivate(i)).toBe(!t.isBlank(i));
    for (let i = 0; i < t.width; i++) if (!path.includes(i)) expect(t.hasPrivate(i)).toBe(false);
  });

  it('every member computes the same tree hash as the committer', () => {
    const g = makeGroup(['a', 'b', 'c', 'd', 'e']);
    const hashes = new Set(g.sessions.map(s => s.tree.hash()));
    expect(hashes.size).toBe(1);
    expect(JSON.parse(g.log[0].body).treeHash).toBe([...hashes][0]);
  });

  it('a leaf that does not match the member\'s derived pre-key is refused by that member', () => {
    const a = makeMember('a'), b = makeMember('b'), c = makeMember('c');
    const sa = sessionFor(a, 'x'), sb = sessionFor(b, 'x');
    const bogus = { ...leafRecordFor(b), publicKey: leafRecordFor(c).publicKey };
    const record = sa.buildCreate({ leaves: [leafRecordFor(a, { type: 'spk', id: 1 }), bogus, leafRecordFor(c)], signedPreKey: a.spk });
    expect(() => sb.apply(record)).toThrow(/does not match my derived pre-key/);
  });

  it('non-members replay structurally but get no secret', () => {
    const g = makeGroup(['a', 'b', 'c']);
    const outsider = sessionFor(makeMember('z'), g.chatId);
    outsider.apply(g.log[0]);
    expect(outsider.status).toBe('removed');
    expect(outsider.epochSecrets.size).toBe(0);
    expect(outsider.tree.hash()).toBe(g.sessions[0].tree.hash());
  });
});