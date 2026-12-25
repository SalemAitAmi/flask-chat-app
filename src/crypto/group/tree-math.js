/**
 * Left-balanced binary tree stored as an array (MLS-style numbering):
 * leaf i ↔ node 2i, internal nodes are odd indices. Pure integer functions.
 * See TBGDH-PROTOCOL.md §2.
 * @module crypto/group/tree-math
 */
export function log2floor(x) { let k = 0; while ((1 << (k + 1)) <= x) k++; return k; }

/** Number of trailing 1 bits = height of the node. Leaves have level 0. */
export function level(x) {
  if ((x & 1) === 0) return 0;
  let k = 0;
  while (((x >> k) & 1) === 1) k++;
  return k;
}

export function nodeWidth(leafCount) { return leafCount === 0 ? 0 : 2 * (leafCount - 1) + 1; }
export function rootIndex(leafCount) { return (1 << log2floor(nodeWidth(leafCount))) - 1; }
export const leafToNode = (i) => 2 * i;
export const nodeToLeaf = (x) => x / 2;
export const isLeafNode = (x) => (x & 1) === 0;

export function leftChild(x) {
  const k = level(x);
  if (k === 0) throw new Error(`node ${x} is a leaf`);
  return x ^ (1 << (k - 1));
}

export function rightChild(x, leafCount) {
  const k = level(x);
  if (k === 0) throw new Error(`node ${x} is a leaf`);
  let r = x ^ (0b11 << (k - 1));
  while (r >= nodeWidth(leafCount)) r = leftChild(r);
  return r;
}

function parentStep(x) {
  const k = level(x);
  const b = (x >> (k + 1)) & 1;
  return (x | (1 << k)) ^ (b << (k + 1));
}

export function parent(x, leafCount) {
  if (x === rootIndex(leafCount)) throw new Error('root has no parent');
  let p = parentStep(x);
  while (p >= nodeWidth(leafCount)) p = parentStep(p);
  return p;
}

export function sibling(x, leafCount) {
  const p = parent(x, leafCount);
  return x < p ? rightChild(p, leafCount) : leftChild(p);
}

/** Ancestors of x from its parent up to and including the root. */
export function directPath(x, leafCount) {
  const r = rootIndex(leafCount);
  const path = [];
  let c = x;
  while (c !== r) { c = parent(c, leafCount); path.push(c); }
  return path;
}

/** Siblings of x and of each node on its direct path (excluding the root). */
export function copath(x, leafCount) {
  if (x === rootIndex(leafCount)) return [];
  const nodes = [x, ...directPath(x, leafCount)];
  nodes.pop();
  return nodes.map(n => sibling(n, leafCount));
}