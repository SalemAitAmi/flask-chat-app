import { describe, it, expect } from 'vitest';
import { epochSecretFromRoot, wrapHistory, unwrapHistory } from '@crypto/group/epoch.js';
import { makeGroup, makeMember, sessionFor, leafRecordFor, broadcast } from '../../helpers/unit/fixtures.js';
import { randomBytes } from '@crypto/primitives/random.js';
import { bytesToHex } from '@crypto/primitives/encoding.js';
import { AeadError } from '@crypto/errors.js';

describe('epoch secrets and history chain', () => {
  it('epoch secret depends on conversation and epoch number', () => {
    const root = randomBytes(32);
    expect(bytesToHex(epochSecretFromRoot(root, 'g', 1))).not.toBe(bytesToHex(epochSecretFromRoot(root, 'g', 2)));
    expect(bytesToHex(epochSecretFromRoot(root, 'g', 1))).not.toBe(bytesToHex(epochSecretFromRoot(root, 'h', 1)));
  });

  it('wrap/unwrap is bound to conversation and epoch', () => {
    const cur = randomBytes(32), prev = randomBytes(32);
    const h = wrapHistory(cur, prev, 'g', 3);
    expect(unwrapHistory(cur, h, 'g', 3)).toEqual(prev);
    expect(() => unwrapHistory(cur, h, 'g', 4)).toThrow(AeadError);
    expect(() => unwrapHistory(randomBytes(32), h, 'g', 3)).toThrow(AeadError);
  });

  it('a late joiner walks the whole chain back to epoch 0', () => {
    const g = makeGroup(['a', 'b', 'c']);
    const msgs = [g.sessions[0].seal('e0')];
    for (let i = 0; i < 4; i++) {
      broadcast(g, g.sessions[i % 3].buildUpdate(g.members[i % 3].spk));
      msgs.push(g.sessions[0].seal(`e${i + 1}`));
    }
    const late = makeMember('late');
    broadcast(g, g.sessions[0].buildAdd(leafRecordFor(late), g.members[0].spk));
    const sl = sessionFor(late, g.chatId);
    sl.applyAll(g.log);
    expect([...sl.epochSecrets.keys()].sort((a, b) => a - b)).toEqual([0, 1, 2, 3, 4, 5]);
    expect(msgs.map(m => sl.open(m))).toEqual(['e0', 'e1', 'e2', 'e3', 'e4']);
  });
});