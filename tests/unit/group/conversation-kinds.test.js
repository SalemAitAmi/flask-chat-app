import { describe, it, expect } from 'vitest';
import { makeGroup, makeMember, sessionFor, leafRecordFor, broadcast } from '../../helpers/unit/fixtures.js';

const captureError = (fn) => { try { fn(); } catch (e) { return e; } return null; };

describe('conversation kinds: direct ↔ group on one protocol', () => {
  it('a 2-member conversation is a direct chat', () => {
    const g = makeGroup(['a', 'b']);
    expect(g.sessions.map(s => s.kind)).toEqual(['direct', 'direct']);
    expect(g.sessions[1].open(g.sessions[0].seal('hi'))).toBe('hi');
  });

  it('promotion without shared history creates a boundary for the newcomer', () => {
    const g = makeGroup(['a', 'b']);
    const dm = g.sessions[1].seal('private');
    const c = makeMember('c');
    broadcast(g, g.sessions[0].buildAdd(leafRecordFor(c), g.members[0].spk, { shareHistory: false }));
    const sc = sessionFor(c, g.chatId);
    sc.applyAll(g.log);
    expect(sc.kind).toBe('group');
    expect(g.sessions[0].kind).toBe('group');
    expect([...sc.epochSecrets.keys()]).toEqual([1]);
    expect(captureError(() => sc.open(dm)).code).toBe('EPOCH_UNAVAILABLE');
    expect(g.sessions[1].open(dm)).toBe('private');                 // original members unaffected
    expect(g.sessions[1].open(sc.seal('hello'))).toBe('hello');
  });

  it('later shared-history adds reach back only to the boundary', () => {
    const g = makeGroup(['a', 'b']);
    const dm = g.sessions[0].seal('dm');
    const c = makeMember('c');
    broadcast(g, g.sessions[0].buildAdd(leafRecordFor(c), g.members[0].spk, { shareHistory: false }));
    const sc = sessionFor(c, g.chatId);
    sc.applyAll(g.log);
    g.sessions.push(sc); g.members.push(c);
    const groupMsg = g.sessions[0].seal('group era');
    const d = makeMember('d');
    broadcast(g, g.sessions[0].buildAdd(leafRecordFor(d), g.members[0].spk));   // shares history
    const sd = sessionFor(d, g.chatId);
    sd.applyAll(g.log);
    expect([...sd.epochSecrets.keys()].sort((x, y) => x - y)).toEqual([1, 2]);
    expect(sd.open(groupMsg)).toBe('group era');
    expect(captureError(() => sd.open(dm)).code).toBe('EPOCH_UNAVAILABLE');
  });

  it('demotion: removing down to two members makes the conversation direct again', () => {
    const g = makeGroup(['a', 'b', 'c']);
    broadcast(g, g.sessions[0].buildRemove('c', g.members[0].spk));
    expect(g.sessions[0].kind).toBe('direct');
    expect(g.sessions[1].kind).toBe('direct');
    expect(g.sessions[2].status).toBe('removed');
    expect(g.sessions[1].open(g.sessions[0].seal('just us'))).toBe('just us');
  });
});