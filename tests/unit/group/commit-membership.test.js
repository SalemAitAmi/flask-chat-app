import { describe, it, expect } from 'vitest';
import { makeGroup, makeMember, sessionFor, leafRecordFor, broadcast } from '../../helpers/unit/fixtures.js';
import { bytesToHex } from '@crypto/primitives/encoding.js';
import { CommitError, EnvelopeError } from '@crypto/errors.js';

const allSame = (sessions, epoch) => new Set(sessions.map(s => bytesToHex(s.epochSecrets.get(epoch)))).size === 1;

describe('add commit (creator only)', () => {
  it('the creator adds a member who can read new AND old messages via the history chain', () => {
    const g = makeGroup(['a', 'b', 'c']);
    const old = g.sessions[1].seal('before dave');
    const dave = makeMember('dave');
    broadcast(g, g.sessions[0].buildAdd(leafRecordFor(dave), g.members[0].spk));
    const sd = sessionFor(dave, g.chatId);
    sd.applyAll(g.log);
    expect(sd.isReady).toBe(true);
    expect(allSame([...g.sessions, sd], 1)).toBe(true);
    expect(sd.open(old)).toBe('before dave');
    expect(g.sessions[2].open(sd.seal('hi all'))).toBe('hi all');
  });

  it('non-creators cannot build an add', () => {
    const g = makeGroup(['a', 'b', 'c']);
    expect(() => g.sessions[2].buildAdd(leafRecordFor(makeMember('e')), g.members[2].spk)).toThrow(/only the conversation creator/);
  });

  it('rejects duplicate members and a full conversation', () => {
    const g = makeGroup(['a', 'b', 'c']);
    expect(() => g.sessions[0].buildAdd(leafRecordFor(g.members[1]), g.members[0].spk)).toThrow(CommitError);
    const big = makeGroup(Array.from({ length: 16 }, (_, i) => `m${i}`));
    expect(() => big.sessions[0].buildAdd(leafRecordFor(makeMember('x')), big.members[0].spk)).toThrow(/full/);
  });
});

describe('remove commit (creator only)', () => {
  it('evicts the target: remaining members share the new secret, the removed cannot derive it', () => {
    const g = makeGroup(['a', 'b', 'c', 'd']);
    const results = broadcast(g, g.sessions[0].buildRemove('c', g.members[0].spk));
    expect(results.every(r => !r.error)).toBe(true);
    const removed = g.sessions[2];
    expect(removed.status).toBe('removed');
    expect(removed.epochSecrets.has(1)).toBe(false);
    expect(allSame([g.sessions[0], g.sessions[1], g.sessions[3]], 1)).toBe(true);
    const msg = g.sessions[1].seal('secret after removal');
    expect(g.sessions[3].open(msg)).toBe('secret after removal');
    expect(() => removed.open(msg)).toThrow(EnvelopeError);
  });

  it('non-creators cannot remove anyone, and the creator cannot remove itself', () => {
    const g = makeGroup(['a', 'b', 'c']);
    expect(() => g.sessions[1].buildRemove('c', g.members[1].spk)).toThrow(/only the conversation creator/);
    expect(() => g.sessions[1].buildRemove('a', g.members[1].spk)).toThrow(/only the conversation creator/);
    expect(() => g.sessions[0].buildRemove('a', g.members[0].spk)).toThrow(/cannot remove itself/);
    expect(() => g.sessions[0].buildRemove('nobody', g.members[0].spk)).toThrow(/not a member/);
  });

  it('a removed member keeps reading epochs it was part of', () => {
    const g = makeGroup(['a', 'b', 'c', 'd']);
    const before = g.sessions[0].seal('old news');
    broadcast(g, g.sessions[0].buildRemove('d', g.members[0].spk));
    expect(g.sessions[3].open(before)).toBe('old news');
  });

  it('remove then re-add (shared history) gives the member everything, including what it missed', () => {
    const g = makeGroup(['a', 'b', 'c', 'd']);
    broadcast(g, g.sessions[0].buildRemove('d', g.members[0].spk));
    const whileOut = g.sessions[1].seal('while d was out');
    broadcast(g, g.sessions[0].buildAdd(leafRecordFor(g.members[3], { id: 2 }), g.members[0].spk));
    const d = g.sessions[3];
    expect(d.isReady).toBe(true);
    expect(d.joinedAt).toBe(2);
    expect(d.open(whileOut)).toBe('while d was out');
  });
});

describe('sequences', () => {
  it.each([3, 5, 8, 13])('size-%i conversation survives add/remove churn with all members in sync', (n) => {
    const g = makeGroup(Array.from({ length: n }, (_, i) => `m${i}`));
    const extra = makeMember('extra');
    broadcast(g, g.sessions[0].buildAdd(leafRecordFor(extra), g.members[0].spk));
    const se = sessionFor(extra, g.chatId);
    se.applyAll(g.log);
    g.sessions.push(se); g.members.push(extra);
    broadcast(g, g.sessions[n - 1].buildUpdate(g.members[n - 1].spk));
    broadcast(g, g.sessions[0].buildRemove('m1', g.members[0].spk));
    const active = g.sessions.filter(s => s.isMember);
    expect(active.length).toBe(n);
    expect(allSame(active, 3)).toBe(true);
    expect(new Set(active.map(s => s.tree.hash())).size).toBe(1);
  });
});