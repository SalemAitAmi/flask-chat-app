/**
 * GroupSession: one member's in-memory view of one conversation (direct or group).
 * State = ratchet tree (public + my private nodes), epoch secrets, signing keys
 * of every member ever seen, my per-epoch send counters. Rebuilt on every load
 * by replaying the server's commit log (TBGDH-PROTOCOL.md §10).
 * @module crypto/group/group-session
 */
import { RatchetTree } from './tree.js';
import { buildCommit, applyCommit } from './commit.js';
import { unwrapHistory } from './epoch.js';
import { sealGroupMessage, openGroupMessage } from './group-envelope.js';
import { GROUP_THRESHOLD } from './constants.js';
import { bytesToHex } from '../primitives/encoding.js';
import { CommitError, EnvelopeError } from '../errors.js';

export class GroupSession {
  constructor({ chatId, username, identity }) {
    this.groupId = String(chatId);
    this.me = { username, identity };
    this.tree = new RatchetTree(this.groupId);
    this.epoch = -1;
    this.epochSecrets = new Map();   // epoch → Uint8Array
    this.records = new Map();        // epoch → { record, body }
    this.signingKeys = new Map();    // username → hex
    this.sendCounters = new Map();   // epoch → next counter
    this.joinedAt = null;
    this.removedAt = null;
  }

  get isMember() { return this.tree.findLeaf(this.me.username) >= 0; }
  get members() { return this.tree.members(); }
  get owner() { return this.tree.owner; }
  get isOwner() { return this.tree.owner === this.me.username; }
  /** 'direct' (2 members) or 'group' (≥ 3) — a label, not a different protocol. */
  get kind() { return this.members.length >= GROUP_THRESHOLD ? 'group' : 'direct'; }

  /** 'empty' | 'ready' | 'removed' | 'pending' (member without current secret — should not happen). */
  get status() {
    if (this.epoch < 0) return 'empty';
    if (this.isMember) return this.epochSecrets.has(this.epoch) ? 'ready' : 'pending';
    return 'removed';
  }
  get isReady() { return this.status === 'ready'; }

  myLeaf() {
    const li = this.tree.findLeaf(this.me.username);
    return li < 0 ? null : this.tree.leaf(li);
  }

  /** True while my leaf still uses a pre-key (i.e. I have never committed). */
  needsLeafRefresh() {
    const l = this.myLeaf();
    return !!l && l.leaf.keyRef.type !== 'leaf';
  }

  // ────────────────────────── applying commits ──────────────────────────

  apply(record, { trustedSigningKeys = null } = {}) {
    const result = applyCommit({ tree: this.tree, record, me: this.me, expectedEpoch: this.epoch + 1,
                                 trustedSigningKeys, knownEpochSecrets: this.epochSecrets });
    this.epoch = result.body.epoch;
    this.records.set(this.epoch, { record, body: result.body });
    for (const l of result.body.leaves) this.signingKeys.set(l.owner, l.signingKey);
    if (result.epochSecret) this.epochSecrets.set(this.epoch, result.epochSecret);
    if (result.previousEpochSecret) {
      this.epochSecrets.set(this.epoch - 1, result.previousEpochSecret);
      this._recoverHistory(this.epoch - 1);
    }
    if (result.joined) { this.joinedAt = this.epoch; this.removedAt = null; }
    if (result.removed) this.removedAt = this.epoch;
    return result;
  }

  applyAll(records, opts = {}) {
    const sorted = [...records].sort((a, b) => JSON.parse(a.body).epoch - JSON.parse(b.body).epoch);
    return sorted.map(r => this.apply(r, opts));
  }

  /** Walk the history chain downwards from epoch `e` until a boundary (commit without `history`). */
  _recoverHistory(e) {
    while (e > 0 && !this.epochSecrets.has(e - 1)) {
      const rec = this.records.get(e);
      if (!rec?.body.history) return;
      this.epochSecrets.set(e - 1, unwrapHistory(this.epochSecrets.get(e), rec.body.history, this.groupId, e));
      e--;
    }
  }

  // ────────────────────────── building commits ──────────────────────────

  _nextCommitOptions(signedPreKey) {
    if (!this.isReady) throw new CommitError(`cannot commit: session is ${this.status}`);
    return { tree: this.tree, epoch: this.epoch + 1, committer: this.me,
             previousEpochSecret: this.epochSecrets.get(this.epoch), signedPreKey };
  }

  buildCreate({ leaves, signedPreKey }) {
    if (this.epoch >= 0) throw new CommitError('conversation already created');
    return buildCommit({ tree: this.tree, epoch: 0, committer: this.me, type: 'create', leaves, signedPreKey });
  }

  /** shareHistory=false starts a history boundary (used when promoting a direct chat). */
  buildAdd(leaf, signedPreKey, { shareHistory = true } = {}) {
    const o = this._nextCommitOptions(signedPreKey);
    return buildCommit({ ...o, previousEpochSecret: shareHistory ? o.previousEpochSecret : null,
                         type: 'add', target: leaf.owner, leaves: [leaf] });
  }
  buildRemove(username, signedPreKey) { return buildCommit({ ...this._nextCommitOptions(signedPreKey), type: 'remove', target: username }); }
  buildUpdate(signedPreKey) { return buildCommit({ ...this._nextCommitOptions(signedPreKey), type: 'update' }); }

  // ────────────────────────────── messages ──────────────────────────────

  noteOwnMessage(env) {
    if (env?.sender !== this.me.username || !Number.isInteger(env.epoch) || !Number.isInteger(env.counter)) return;
    const next = this.sendCounters.get(env.epoch) ?? 0;
    if (env.counter >= next) this.sendCounters.set(env.epoch, env.counter + 1);
  }

  seal(plaintext) {
    if (!this.isReady) throw new EnvelopeError(`session not ready (${this.status})`);
    const counter = this.sendCounters.get(this.epoch) ?? 0;
    this.sendCounters.set(this.epoch, counter + 1);
    return sealGroupMessage({ epochSecret: this.epochSecrets.get(this.epoch), signingPrivateKey: this.me.identity.sig.privateKey,
                              groupId: this.groupId, epoch: this.epoch, sender: this.me.username, counter, plaintext });
  }

  open(envelope) {
    return openGroupMessage({ envelope, expectedGroupId: this.groupId,
                              getEpochSecret: e => this.epochSecrets.get(e) ?? null,
                              getSigningKey: u => this.signingKeys.get(u) ?? null });
  }

  exportForWorker() {
    return { epochSecrets: Object.fromEntries([...this.epochSecrets].map(([e, s]) => [e, bytesToHex(s)])),
             signingKeys: Object.fromEntries(this.signingKeys) };
  }

  summary() {
    return { groupId: this.groupId, owner: this.owner, kind: this.kind, epoch: this.epoch, status: this.status, members: this.members,
             knownEpochs: [...this.epochSecrets.keys()].sort((a, b) => a - b), joinedAt: this.joinedAt, removedAt: this.removedAt,
             needsLeafRefresh: this.needsLeafRefresh(), tree: this.tree.summary() };
  }
}