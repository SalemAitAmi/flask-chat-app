import { describe, it, expect } from 'vitest';
import { makeGroup, broadcast, sessionFor } from '../../helpers/unit/fixtures.js';
import { bytesToHex } from '@crypto/primitives/encoding.js';

describe('update commit (leaf refresh, any member)', () => {
  it('replaces a pre-key leaf with a self-generated one and rotates the epoch secret', () => {
    const g = makeGroup(['a', 'b', 'c']);
    const before = bytesToHex(g.sessions[1].epochSecrets.get(0));
    expect(g.sessions[1].needsLeafRefresh()).toBe(true);
    broadcast(g, g.sessions[1].buildUpdate(g.members[1].spk));
    expect(g.sessions[1].needsLeafRefresh()).toBe(false);
    const after = new Set(g.sessions.map(s => bytesToHex(s.epochSecrets.get(1))));
    expect(after.size).toBe(1);
    expect([...after][0]).not.toBe(before);
    expect(g.sessions[0].open(g.sessions[1].seal('fresh'))).toBe('fresh');
  });

  it('the committer recovers its own path on replay from selfEncap', () => {
    const g = makeGroup(['a', 'b', 'c']);
    broadcast(g, g.sessions[2].buildUpdate(g.members[2].spk));
    const replay = sessionFor(g.members[2], g.chatId);
    replay.applyAll(g.log);
    expect(replay.isReady).toBe(true);
    expect(bytesToHex(replay.epochSecrets.get(1))).toBe(bytesToHex(g.sessions[2].epochSecrets.get(1)));
    expect(replay.tree.hash()).toBe(g.sessions[2].tree.hash());
  });
});