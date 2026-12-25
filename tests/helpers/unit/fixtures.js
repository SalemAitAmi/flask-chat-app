/**
 * Shared fixtures for unit tests. Identities here use random seeds (no PBKDF2)
 * so group tests stay fast; passphrase derivation is covered in identity tests.
 */
import { identityFromSeed } from '@crypto/identity/identity.js';
import { derivePreKey, PREKEY_TYPES } from '@crypto/identity/prekeys.js';
import { randomBytes } from '@crypto/primitives/random.js';
import { bytesToHex } from '@crypto/primitives/encoding.js';
import { GroupSession } from '@crypto/group/group-session.js';

export function makeMember(username, { spkId = 1 } = {}) {
  const identity = identityFromSeed(randomBytes(32));
  return { username, identity, spk: derivePreKey(identity, PREKEY_TYPES.SIGNED, spkId) };
}

/** Leaf record as a creator would build it from a claimed bundle. */
export function leafRecordFor(member, { type = PREKEY_TYPES.ONE_TIME, id = 1 } = {}) {
  const pk = type === 'leaf' ? member.spk : derivePreKey(member.identity, type, id);
  return { owner: member.username, signingKey: bytesToHex(member.identity.sig.publicKey),
           publicKey: bytesToHex(pk.publicKey), keyRef: { type, id } };
}

export function sessionFor(member, chatId) {
  return new GroupSession({ chatId, username: member.username, identity: member.identity });
}

/**
 * Build a group of `names` (first is the creator). Returns members, sessions
 * (all synced through the create commit) and the record log.
 */
export function makeGroup(names, chatId = 'g1') {
  const members = names.map(n => makeMember(n));
  const sessions = members.map(m => sessionFor(m, chatId));
  const [creator] = members;
  const leaves = members.map((m, i) => i === 0 ? leafRecordFor(m, { type: PREKEY_TYPES.SIGNED, id: 1 }) : leafRecordFor(m));
  const record = sessions[0].buildCreate({ leaves, signedPreKey: creator.spk });
  const log = [record];
  for (const s of sessions) s.apply(record);
  return { members, sessions, log, chatId };
}

/** Apply a freshly built record to every session and append it to the log. */
export function broadcast(group, record) {
  group.log.push(record);
  return group.sessions.map(s => { try { return s.apply(record); } catch (e) { return { error: e }; } });
}