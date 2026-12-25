import { describe, it, expect } from 'vitest';
import { makeGroup, makeMember, sessionFor, leafRecordFor } from '../../helpers/unit/fixtures.js';
import { CommitError } from '@crypto/errors.js';
import { sign } from '@crypto/primitives/keys.js';
import { buildCommit, commitSignaturePayload } from '@crypto/group/commit.js';
import { bytesToHex } from '@crypto/primitives/encoding.js';

const resign = (body, identity) => {
  const str = JSON.stringify(body);
  return { body: str, signature: bytesToHex(sign(identity.sig.privateKey, commitSignaturePayload(str))) };
};

describe('commit validation', () => {
  it('rejects a commit whose signature does not match its body', () => {
    const g = makeGroup(['a', 'b', 'c']);
    const r = g.sessions[0].buildUpdate(g.members[0].spk);
    expect(() => g.sessions[1].apply({ ...r, body: r.body.replace('"type":"update"', '"type":"update" ') })).toThrow(/invalid commit signature/);
  });

  it('rejects a commit signed by a non-member even with a valid signature', () => {
    const g = makeGroup(['a', 'b', 'c']);
    const z = makeMember('z');
    const body = JSON.parse(g.sessions[0].buildUpdate(g.members[0].spk).body);
    body.committer = 'z';
    expect(() => g.sessions[1].apply(resign(body, z.identity))).toThrow(/not a member/);
  });

  it('rejects a correctly signed membership change by a member who is not the creator', () => {
    const g = makeGroup(['a', 'b', 'c']);
    const forgedTree = g.sessions[1].tree.clone();
    forgedTree.owner = 'b';                       // b pretends to own the conversation
    const record = buildCommit({ tree: forgedTree, epoch: 1, committer: { username: 'b', identity: g.members[1].identity },
      type: 'remove', target: 'c', previousEpochSecret: g.sessions[1].epochSecrets.get(0), signedPreKey: g.members[1].spk });
    expect(() => g.sessions[0].apply(record)).toThrow(/only the conversation creator/);
    expect(() => g.sessions[2].apply(record)).toThrow(/only the conversation creator/);
  });

  it('rejects out-of-order epochs', () => {
    const g = makeGroup(['a', 'b', 'c']);
    const r1 = g.sessions[0].buildUpdate(g.members[0].spk);
    g.sessions[0].apply(r1);
    const r2 = g.sessions[0].buildUpdate(g.members[0].spk);
    expect(() => g.sessions[1].apply(r2)).toThrow(/expected epoch 1, got 2/);
    expect(() => g.sessions[1].apply(r1)).not.toThrow();
  });

  it('rejects create against the key directory when the committer key differs', () => {
    const a = makeMember('a'), b = makeMember('b');
    const r = sessionFor(a, 'x').buildCreate({ leaves: [leafRecordFor(a, { type: 'spk', id: 1 }), leafRecordFor(b)], signedPreKey: a.spk });
    expect(() => sessionFor(b, 'x').apply(r, { trustedSigningKeys: { a: 'ff'.repeat(32) } })).toThrow(/key directory/);
    expect(() => sessionFor(b, 'x').apply(r, { trustedSigningKeys: { a: bytesToHex(a.identity.sig.publicKey) } })).not.toThrow();
  });

  it('rejects malformed records', () => {
    const g = makeGroup(['a', 'b', 'c']);
    expect(() => g.sessions[0].apply({ body: 'not json', signature: 'aa'.repeat(64) })).toThrow(CommitError);
    expect(() => g.sessions[0].apply({ body: '{}', signature: 'zz' })).toThrow(CommitError);
  });

  it('detects a published node key that does not match the path secrets', () => {
    const g = makeGroup(['a', 'b', 'c']);
    const body = JSON.parse(g.sessions[0].buildUpdate(g.members[0].spk).body);
    body.path.nodes[body.path.nodes.length - 1].publicKey = 'ab'.repeat(32);
    expect(() => g.sessions[1].apply(resign(body, g.members[0].identity))).toThrow(/derived node key does not match|tree hash/);
  });
});