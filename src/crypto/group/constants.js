/**
 * TBGDH v2 constants (docs/TBGDH-PROTOCOL.md). Every conversation — direct or
 * group — uses this protocol; "direct" simply means two members.
 * @module crypto/group/constants
 */
export const PROTOCOL_VERSION = 2;
export const ENVELOPE_KIND = 'tbgdh';
export const MAX_MEMBERS = 16;
export const MIN_MEMBERS = 2;        // removals below this are refused (manager + server)
export const GROUP_THRESHOLD = 3;    // ≥ 3 members is displayed as a group chat, 2 as a direct chat
export const COMMIT_TYPES = Object.freeze(['create', 'add', 'remove', 'update']);

/** HKDF labels (all go through primitives/kdf `derive`). */
export const LABELS = Object.freeze({
  PATH: 'PathSecret',
  NODE: 'NodeSecret',
  ENCAP: 'Encap',
  EPOCH: 'EpochSecret',
  HISTORY: 'HistoryKey',
  MESSAGE: 'GroupMessage',
  COMMIT_SIG: 'GroupCommit',
  MSG_SIG: 'GroupMessageSig'
});