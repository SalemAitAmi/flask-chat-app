import { describe, it, expect } from 'vitest';
import { makeGroup, makeMember, sessionFor, leafRecordFor, broadcast } from '../../helpers/unit/fixtures.js';
import { bytesToHex } from '@crypto/primitives/encoding.js';

describe('GroupSession replay from the commit log', () => {
  it('a fresh session for any member reproduces the live state', () => {
    const g = makeGroup(['a', 'b', 'c', 'd']);
    broadcast(g, g.sessions[1].buildUpdate(g.members[1].spk));
    broadcast(g, g.sessions[0].buildRemove('c', g.members[0].spk));
    broadcast(g, g.sessions[0].buildAdd(leafRecordFor(makeMember('e')), g.members[0].spk));
    for (const i of [0, 1, 3]) {
      const replay = sessionFor(g.members[i], g.chatId);
      replay.applyAll(g.log);
      expect(replay.summary()).toEqual(g.sessions[i].summary());
      expect(bytesToHex(replay.epochSecrets.get(3))).toBe(bytesToHex(g.sessions[i].epochSecrets.get(3)));
    }
  });

  it('send counters are recovered from own messages per epoch', () => {
    const g = makeGroup(['a', 'b', 'c']);
    const sent = [g.sessions[0].seal('1'), g.sessions[0].seal('2')];
    broadcast(g, g.sessions[0].buildUpdate(g.members[0].spk));
    sent.push(g.sessions[0].seal('3'));
    const replay = sessionFor(g.members[0], g.chatId);
    replay.applyAll(g.log);
    sent.forEach(e => replay.noteOwnMessage(e));
    expect(replay.seal('4').counter).toBe(1);
    expect(replay.sendCounters.get(0)).toBe(2);
  });

  it('status transitions: empty → ready → removed', () => {
    const g = makeGroup(['a', 'b', 'c', 'd']);
    const fresh = sessionFor(g.members[3], g.chatId);
    expect(fresh.status).toBe('empty');
    fresh.apply(g.log[0]);
    expect(fresh.status).toBe('ready');
    fresh.apply(g.sessions[0].buildRemove('d', g.members[0].spk));
    expect(fresh.status).toBe('removed');
    expect(fresh.removedAt).toBe(1);
    expect(() => fresh.seal('x')).toThrow(/removed/);
  });

  it('exportForWorker carries only hex secrets and signing keys', () => {
    const g = makeGroup(['a', 'b', 'c']);
    const ex = g.sessions[0].exportForWorker();
    expect(Object.keys(ex.epochSecrets)).toEqual(['0']);
    expect(Object.keys(ex.signingKeys).sort()).toEqual(['a', 'b', 'c']);
  });
});