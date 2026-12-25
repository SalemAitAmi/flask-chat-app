/**
 * RatchetTree: the public conversation tree plus the private keys this member holds.
 *
 * node = null (blank) | { publicKey, privateKey|null, leaf|null }
 * leaf meta = { owner, signingKey (hex), keyRef: { type: 'spk'|'otpk'|'leaf', id } }
 * owner     = username of the conversation creator (set by the `create` commit,
 *             part of the hashed public state; only the owner changes membership).
 *
 * Invariant (TBGDH-PROTOCOL.md §2.4): every non-blank node's private key is
 * known to every member below it.
 * @module crypto/group/tree
 */
import { hash } from '../primitives/kdf.js';
import { bytesToHex, hexToBytes, utf8ToBytes } from '../primitives/encoding.js';
import { nodeWidth, directPath, leafToNode, isLeafNode, leftChild, rightChild } from './tree-math.js';

const cloneMeta = (m) => ({ owner: m.owner, signingKey: m.signingKey, keyRef: { type: m.keyRef.type, id: m.keyRef.id ?? null } });

export class RatchetTree {
  constructor(groupId, nodes = [], owner = null) {
    this.groupId = String(groupId);
    this.nodes = nodes;
    this.owner = owner;
  }

  get width() { return this.nodes.length; }
  get leafCount() { return this.width === 0 ? 0 : (this.width + 1) / 2; }

  node(i) { return this.nodes[i] ?? null; }
  isBlank(i) { return this.node(i) === null; }
  hasPrivate(i) { const n = this.node(i); return !!(n && n.privateKey); }
  leaf(li) { return this.node(leafToNode(li)); }

  leaves() {
    const out = [];
    for (let li = 0; li < this.leafCount; li++) {
      const node = this.leaf(li);
      if (node) out.push({ leafIndex: li, node });
    }
    return out;
  }

  findLeaf(username) {
    for (const { leafIndex, node } of this.leaves()) if (node.leaf?.owner === username) return leafIndex;
    return -1;
  }

  members() { return this.leaves().map(l => l.node.leaf.owner); }

  /** [leaf node, parent, ..., root] */
  directPathOf(li) {
    const x = leafToNode(li);
    return [x, ...directPath(x, this.leafCount)];
  }

  /** Smallest set of non-blank nodes covering every non-blank leaf under i. */
  resolution(i) {
    if (!this.isBlank(i)) return [i];
    if (isLeafNode(i)) return [];
    return [...this.resolution(leftChild(i)), ...this.resolution(rightChild(i, this.leafCount))];
  }

  setPublic(i, publicKey) {
    const prev = this.node(i);
    this.nodes[i] = { publicKey, privateKey: null, leaf: prev?.leaf ?? null };
  }

  setKeys(i, { publicKey, privateKey }) {
    const prev = this.node(i);
    this.nodes[i] = { publicKey, privateKey, leaf: prev?.leaf ?? null };
  }

  setLeafMeta(li, meta) {
    const i = leafToNode(li);
    const prev = this.node(i);
    if (!prev) throw new Error(`leaf ${li} is blank`);
    this.nodes[i] = { ...prev, leaf: cloneMeta(meta) };
  }

  /** First blank leaf slot, else append; blanks the new leaf's direct path. */
  addLeaf(meta, publicKey) {
    let li = -1;
    for (let k = 0; k < this.leafCount; k++) if (!this.leaf(k)) { li = k; break; }
    if (li < 0) {
      li = this.leafCount;
      const w = nodeWidth(li + 1);
      while (this.nodes.length < w) this.nodes.push(null);
    }
    const x = leafToNode(li);
    this.nodes[x] = { publicKey, privateKey: null, leaf: cloneMeta(meta) };
    for (const p of directPath(x, this.leafCount)) this.nodes[p] = null;
    return li;
  }

  blankLeaf(li) {
    const x = leafToNode(li);
    if (!this.node(x)) throw new Error(`leaf ${li} is already blank`);
    for (const p of directPath(x, this.leafCount)) this.nodes[p] = null;
    this.nodes[x] = null;
  }

  clone() {
    return new RatchetTree(this.groupId, this.nodes.map(n => n
      ? { publicKey: n.publicKey, privateKey: n.privateKey, leaf: n.leaf ? cloneMeta(n.leaf) : null }
      : null), this.owner);
  }

  /** Canonical public form; field order is fixed so `hash()` is deterministic. */
  serializePublic() {
    return {
      groupId: this.groupId,
      owner: this.owner,
      nodes: this.nodes.map(n => {
        if (!n) return null;
        const out = { publicKey: bytesToHex(n.publicKey) };
        if (n.leaf) out.leaf = { owner: n.leaf.owner, signingKey: n.leaf.signingKey, keyRef: { type: n.leaf.keyRef.type, id: n.leaf.keyRef.id ?? null } };
        return out;
      })
    };
  }

  static fromPublic(data) {
    return new RatchetTree(data.groupId, data.nodes.map(n => n
      ? { publicKey: hexToBytes(n.publicKey), privateKey: null, leaf: n.leaf ? cloneMeta(n.leaf) : null }
      : null), data.owner ?? null);
  }

  hash() { return bytesToHex(hash(utf8ToBytes(JSON.stringify(this.serializePublic())))); }

  summary() {
    return { groupId: this.groupId, owner: this.owner, width: this.width, leafCount: this.leafCount, members: this.members(),
             privateNodes: this.nodes.reduce((c, n, i) => c + (this.hasPrivate(i) ? 1 : 0), 0) };
  }
}