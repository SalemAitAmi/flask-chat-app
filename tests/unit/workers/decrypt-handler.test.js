import { describe, it, expect } from 'vitest';
import { handleDecryptRequest } from '@crypto/workers/decrypt-handler.js';
import { makeGroup, makeMember, leafRecordFor, broadcast, sessionFor } from '../../helpers/unit/fixtures.js';

describe('decrypt worker handler', () => {
  it('answers ping', () => { expect(handleDecryptRequest({ type: 'ping', requestId: 1 })).toEqual({ type: 'pong', requestId: 1 }); });

  it('decrypts a batch from exported key material and reports per-message errors with codes', () => {
    const g = makeGroup(['a', 'b', 'c']);
    const good = g.sessions[1].seal('from b');
    const messages = [{ envelope: good }, { envelope: JSON.stringify(good) }, { envelope: { ...g.sessions[1].seal('x'), sender: 'c' } }, { envelope: '{bad' }];
    const res = handleDecryptRequest({ type: 'decryptBatch', requestId: 3, chatId: g.chatId, keyMaterial: g.sessions[0].exportForWorker(), messages });
    expect(res.results[0]).toEqual({ plaintext: 'from b', error: null, code: null });
    expect(res.results[1].plaintext).toBe('from b');
    expect(res.results[2].error).toMatch(/signature/);
    expect(res.results[3].plaintext).toBeNull();
  });

  it('marks messages from before a history boundary as EPOCH_UNAVAILABLE', () => {
    const g = makeGroup(['a', 'b']);
    const dm = g.sessions[0].seal('dm');
    const c = makeMember('c');
    broadcast(g, g.sessions[0].buildAdd(leafRecordFor(c), g.members[0].spk, { shareHistory: false }));
    const sc = sessionFor(c, g.chatId);
    sc.applyAll(g.log);
    const res = handleDecryptRequest({ type: 'decryptBatch', requestId: 4, chatId: g.chatId, keyMaterial: sc.exportForWorker(), messages: [{ envelope: dm }] });
    expect(res.results[0].code).toBe('EPOCH_UNAVAILABLE');
  });

  it('reports unknown request types', () => {
    expect(handleDecryptRequest({ type: 'nope', requestId: 5 }).type).toBe('error');
  });
});