/**
 * Building and applying TBGDH v2 commits (TBGDH-PROTOCOL.md §4-§6).
 *
 * A commit is { body: <JSON string>, signature: <Ed25519 over "GroupCommit|"+body> }.
 * `buildCommit` never mutates the caller's tree: the committer, like every
 * other member, learns the new state only by `applyCommit` (single code path;
 * the committer's own leaf secret is recoverable from `selfEncap`).
 * Membership authority: only `tree.owner` (the creator) may add or remove.
 * @module crypto/group/commit
 */
import { sibling, leafToNode } from './tree-math.js';
import { encapsulate, decapsulate, encapContext, nextPathSecret, nodeKeyPairFromSecret } from './encapsulation.js';
import { epochSecretFromRoot, wrapHistory, unwrapHistory } from './epoch.js';
import { derivePreKey, PREKEY_TYPES } from '../identity/prekeys.js';
import { sign, verify } from '../primitives/keys.js';
import { randomBytes } from '../primitives/random.js';
import { bytesToHex, hexToBytes, utf8ToBytes, HEX32, HEX64 } from '../primitives/encoding.js';
import { PROTOCOL_VERSION, COMMIT_TYPES, MAX_MEMBERS, LABELS } from './constants.js';
import { CommitError } from '../errors.js';

export function commitSignaturePayload(bodyString) { return utf8ToBytes(`${LABELS.COMMIT_SIG}|${bodyString}`); }

// ───────────────────────────── validation helpers ─────────────────────────────

export function validateLeafRecord(l) {
  if (!l || typeof l.owner !== 'string' || !l.owner) throw new CommitError('leaf record missing owner');
  if (!HEX32.test(l.signingKey ?? '') || !HEX32.test(l.publicKey ?? '')) throw new CommitError(`leaf record for ${l.owner} has malformed keys`);
  if (!l.keyRef || ![PREKEY_TYPES.SIGNED, PREKEY_TYPES.ONE_TIME].includes(l.keyRef.type) ||
      !Number.isInteger(l.keyRef.id) || l.keyRef.id < 0) throw new CommitError(`leaf record for ${l.owner} must reference a pre-key`);
}

export function serializeLeafRecord(l) {
  validateLeafRecord(l);
  return { owner: l.owner, signingKey: l.signingKey, publicKey: l.publicKey, keyRef: { type: l.keyRef.type, id: l.keyRef.id } };
}

function validateBody(body, groupId) {
  if (!body || body.v !== PROTOCOL_VERSION) throw new CommitError('unsupported commit version');
  if (body.groupId !== groupId) throw new CommitError('commit belongs to another conversation');
  if (!Number.isInteger(body.epoch) || body.epoch < 0) throw new CommitError('invalid epoch');
  if (!COMMIT_TYPES.includes(body.type)) throw new CommitError(`unknown commit type ${body.type}`);
  if (typeof body.committer !== 'string' || !body.committer) throw new CommitError('missing committer');
  if (body.target !== null && typeof body.target !== 'string') throw new CommitError('invalid target');
  if (!Array.isArray(body.leaves)) throw new CommitError('leaves must be an array');
  const p = body.path;
  if (!p || !Number.isInteger(p.leafIndex) || !Array.isArray(p.nodes) || !Array.isArray(p.encaps)) throw new CommitError('malformed path');
  if (!p.nodes.every(n => Number.isInteger(n.index) && HEX32.test(n.publicKey ?? ''))) throw new CommitError('malformed path nodes');
  if (!body.selfEncap?.keyRef || body.selfEncap.keyRef.type !== PREKEY_TYPES.SIGNED || !Number.isInteger(body.selfEncap.keyRef.id)) throw new CommitError('malformed selfEncap');
  if (typeof body.treeHash !== 'string') throw new CommitError('missing treeHash');
}

function addLeafFromRecord(tree, rec) {
  validateLeafRecord(rec);
  if (tree.findLeaf(rec.owner) >= 0) throw new CommitError(`${rec.owner} is already a member`);
  tree.addLeaf({ owner: rec.owner, signingKey: rec.signingKey, keyRef: { type: rec.keyRef.type, id: rec.keyRef.id } }, hexToBytes(rec.publicKey));
}

function requireOwner(tree, committer) {
  if (committer !== tree.owner) throw new CommitError('only the conversation creator can change membership');
}

/** Structural part of a commit; identical for committer (on a clone) and receivers. */
function applyStructure(tree, { type, target, leaves, committer }) {
  const members = tree.members();
  switch (type) {
    case 'create':
      if (tree.width !== 0) throw new CommitError('create on a non-empty tree');
      if (!leaves.length || target !== null) throw new CommitError('create requires leaves and no target');
      if (!leaves.some(l => l.owner === committer)) throw new CommitError('committer must be one of the created leaves');
      tree.owner = committer;
      for (const l of leaves) addLeafFromRecord(tree, l);
      break;
    case 'add':
      requireOwner(tree, committer);
      if (typeof target !== 'string' || leaves.length !== 1 || leaves[0].owner !== target) throw new CommitError('add must carry exactly the target leaf');
      if (members.length >= MAX_MEMBERS) throw new CommitError(`conversation is full (${MAX_MEMBERS})`);
      addLeafFromRecord(tree, leaves[0]);
      break;
    case 'remove':
      requireOwner(tree, committer);
      if (typeof target !== 'string' || leaves.length) throw new CommitError('remove carries a target and no leaves');
      if (!members.includes(target)) throw new CommitError(`${target} is not a member`);
      if (target === committer) throw new CommitError('a member cannot remove itself');
      tree.blankLeaf(tree.findLeaf(target));
      break;
    case 'update':
      if (target !== null || leaves.length) throw new CommitError('update carries no membership change');
      break;
    default:
      throw new CommitError(`unknown commit type ${type}`);
  }
}

/** A member whose leaf was just added verifies the leaf really is its own pre-key. */
function installMyPreKeyLeaf(tree, li, me) {
  const node = tree.leaf(li);
  const meta = node.leaf;
  if (meta.signingKey !== bytesToHex(me.identity.sig.publicKey)) throw new CommitError('my leaf carries a foreign signing key');
  if (![PREKEY_TYPES.SIGNED, PREKEY_TYPES.ONE_TIME].includes(meta.keyRef.type)) throw new CommitError('my leaf is not a pre-key leaf');
  const pk = derivePreKey(me.identity, meta.keyRef.type, meta.keyRef.id);
  if (bytesToHex(pk.publicKey) !== bytesToHex(node.publicKey)) throw new CommitError('my leaf key does not match my derived pre-key');
  tree.setKeys(leafToNode(li), pk);
}

// ───────────────────────────────── build ──────────────────────────────────────

/**
 * @param {object} o
 * @param {RatchetTree} o.tree                     current tree (not mutated)
 * @param {number} o.epoch                         epoch this commit creates
 * @param {{username, identity}} o.committer
 * @param {'create'|'add'|'remove'|'update'} o.type
 * @param {string|null} o.target
 * @param {Array} o.leaves                         leaf records to add (create/add)
 * @param {Uint8Array|null} o.previousEpochSecret  wrapped into the history chain; null = history boundary
 * @param {object} o.signedPreKey                  committer's current SPK (for selfEncap)
 */
export function buildCommit({ tree, epoch, committer, type, target = null, leaves = [], previousEpochSecret = null, signedPreKey }) {
  if (!COMMIT_TYPES.includes(type)) throw new CommitError(`unknown commit type ${type}`);
  if (!signedPreKey?.privateKey || !Number.isInteger(signedPreKey.keyId)) throw new CommitError('committer signed pre-key required');
  const groupId = tree.groupId;
  const work = tree.clone();
  const leafRecords = leaves.map(serializeLeafRecord);
  applyStructure(work, { type, target, leaves: leafRecords, committer: committer.username });

  const li = work.findLeaf(committer.username);
  if (li < 0) throw new CommitError('committer is not a member after this commit');
  const path = work.directPathOf(li);
  const n = work.leafCount;

  const leafSecret = randomBytes(32);
  let secret = leafSecret;
  const nodes = [];
  const encaps = [];
  for (let i = 0; i < path.length; i++) {
    if (i > 0) {
      secret = nextPathSecret(secret);
      for (const r of work.resolution(sibling(path[i - 1], n))) {
        encaps.push({ level: i, to: r, ...encapsulate(work.node(r).publicKey, secret, encapContext(groupId, epoch, r)) });
      }
    }
    const kp = nodeKeyPairFromSecret(secret);
    work.setKeys(path[i], kp);
    nodes.push({ index: path[i], publicKey: bytesToHex(kp.publicKey) });
  }
  work.setLeafMeta(li, { ...work.leaf(li).leaf, keyRef: { type: 'leaf', id: null } });
  const epochSecret = epochSecretFromRoot(secret, groupId, epoch);

  const body = {
    v: PROTOCOL_VERSION, groupId, epoch, committer: committer.username, type, target,
    leaves: leafRecords,
    path: { leafIndex: li, nodes, encaps },
    selfEncap: { keyRef: { type: PREKEY_TYPES.SIGNED, id: signedPreKey.keyId },
                 ...encapsulate(signedPreKey.publicKey, leafSecret, encapContext(groupId, epoch, `self:${committer.username}`)) },
    history: previousEpochSecret ? wrapHistory(epochSecret, previousEpochSecret, groupId, epoch) : null,
    treeHash: work.hash(),
    timestamp: Date.now()
  };
  const bodyString = JSON.stringify(body);
  return { body: bodyString, signature: bytesToHex(sign(committer.identity.sig.privateKey, commitSignaturePayload(bodyString))) };
}

// ───────────────────────────────── apply ──────────────────────────────────────

/**
 * Apply a commit to `tree` (mutates it). Throws CommitError and leaves the tree
 * in an undefined state on failure — callers must discard it.
 *
 * @returns {{ body, epochSecret: Uint8Array|null, previousEpochSecret: Uint8Array|null, joined, removed, members }}
 */
export function applyCommit({ tree, record, me, expectedEpoch = null, trustedSigningKeys = null, knownEpochSecrets = null }) {
  if (!record || typeof record.body !== 'string' || !HEX64.test(record.signature ?? '')) throw new CommitError('malformed commit record');
  let body;
  try { body = JSON.parse(record.body); } catch { throw new CommitError('commit body is not JSON'); }
  validateBody(body, tree.groupId);
  if (expectedEpoch !== null && body.epoch !== expectedEpoch) throw new CommitError(`expected epoch ${expectedEpoch}, got ${body.epoch}`);
  const { groupId, epoch } = body;

  // 1. Authenticate the committer (roster key, or — for create — the key asserted in the body).
  const committerLeaf = tree.findLeaf(body.committer);
  let signingKey = committerLeaf >= 0 ? tree.leaf(committerLeaf).leaf.signingKey : null;
  if (body.type === 'create') {
    if (tree.width !== 0) throw new CommitError('create on a non-empty tree');
    signingKey = body.leaves.find(l => l.owner === body.committer)?.signingKey ?? null;
  } else if (committerLeaf < 0) {
    throw new CommitError(`committer ${body.committer} is not a member`);
  }
  if (trustedSigningKeys?.[body.committer] && trustedSigningKeys[body.committer] !== signingKey) {
    throw new CommitError('committer signing key does not match the key directory');
  }
  if (!signingKey || !verify(hexToBytes(signingKey), commitSignaturePayload(record.body), hexToBytes(record.signature))) {
    throw new CommitError('invalid commit signature');
  }

  // 2. Structural change (includes the creator rule for add/remove).
  const wasMember = tree.findLeaf(me.username) >= 0;
  applyStructure(tree, body);
  const myLeafIndex = tree.findLeaf(me.username);
  const joined = myLeafIndex >= 0 && !wasMember;
  if (joined) installMyPreKeyLeaf(tree, myLeafIndex, me);

  // 3. Publish the committer's new path keys.
  if (tree.findLeaf(body.committer) !== body.path.leafIndex) throw new CommitError('path leaf index does not match committer');
  const path = tree.directPathOf(body.path.leafIndex);
  if (body.path.nodes.length !== path.length || body.path.nodes.some((nd, i) => nd.index !== path[i])) {
    throw new CommitError('published path does not match tree shape');
  }
  for (const nd of body.path.nodes) tree.setPublic(nd.index, hexToBytes(nd.publicKey));
  tree.setLeafMeta(body.path.leafIndex, { ...tree.leaf(body.path.leafIndex).leaf, keyRef: { type: 'leaf', id: null } });

  // 4. Recover the path secret addressed to me and derive upward.
  let epochSecret = null;
  if (myLeafIndex >= 0) {
    let level;
    let secret;
    if (body.committer === me.username) {
      const spk = derivePreKey(me.identity, PREKEY_TYPES.SIGNED, body.selfEncap.keyRef.id);
      secret = decapsulate(spk.privateKey, body.selfEncap, encapContext(groupId, epoch, `self:${me.username}`));
      level = 0;
    } else {
      const e = body.path.encaps.find(x => Number.isInteger(x.to) && Number.isInteger(x.level) && tree.hasPrivate(x.to));
      if (!e) throw new CommitError('no encapsulation addressed to this member');
      secret = decapsulate(tree.node(e.to).privateKey, e, encapContext(groupId, epoch, e.to));
      level = e.level;
    }
    if (level < 0 || level >= path.length) throw new CommitError('encapsulation level out of range');
    for (let i = level; i < path.length; i++) {
      if (i > level) secret = nextPathSecret(secret);
      const kp = nodeKeyPairFromSecret(secret);
      if (bytesToHex(kp.publicKey) !== body.path.nodes[i].publicKey) throw new CommitError('derived node key does not match published key');
      tree.setKeys(path[i], kp);
    }
    epochSecret = epochSecretFromRoot(secret, groupId, epoch);
  }

  // 5. Consistency and history chain.
  if (tree.hash() !== body.treeHash) throw new CommitError('tree hash mismatch');
  let previousEpochSecret = null;
  if (epochSecret && body.history && epoch > 0 && !knownEpochSecrets?.has(epoch - 1)) {
    previousEpochSecret = unwrapHistory(epochSecret, body.history, groupId, epoch);
  }
  return { body, epochSecret, previousEpochSecret, joined,
           removed: body.type === 'remove' && body.target === me.username, members: tree.members() };
}