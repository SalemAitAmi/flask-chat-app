/**
 * TBGDH Tree implementation.
 * @module crypto/tbgdh-tree
 */

import { x25519 } from '@noble/curves/ed25519';
import * as ed25519 from '@noble/ed25519';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import { sha512 } from '@noble/hashes/sha512';
import { chacha20poly1305 } from '@noble/ciphers/chacha';
import { bytesToHex, hexToBytes, randomBytes } from '@noble/hashes/utils';
import * as cryptoUtils from './utils.js';

import {
  NodeType,
  SyncEventType,
  TBGDH_VERSION,
  GROUP_SECRET_CONTEXT,
  MESSAGE_KEY_CONTEXT,
  PROXY_AUTH_CONTEXT
} from './tbgdh-constants.js';

import { TBGDHNode, ProxyBranchData } from './tbgdh-node.js';
import { BranchSyncManager } from './tbgdh-sync.js';

ed25519.etc.sha512Sync = (...m) => sha512(ed25519.etc.concatBytes(...m));

export class TBGDHTree {
  constructor(groupId) {
    this.groupId = groupId;
    this.version = 0;
    // epochVersion only increments on membership changes (add/remove).
    // Used for key derivation so structural-only changes don't invalidate keys.
    this.epochVersion = 0;
    this.root = null;
    this.leaves = new Map();
    this.nodes = new Map();
    this.proxyBranches = new Map();
    this.groupSecret = null;
    this.creatorId = null;
    this.nextNodeId = 0;
    this.syncManager = null;
  }

  _generateNodeId() { return `node_${this.nextNodeId++}`; }

  _ensureUint8Array(value, name) {
    if (value instanceof Uint8Array) return value;
    if (value === null || value === undefined) {
      throw new Error(`${name} is null or undefined`);
    }
    if (ArrayBuffer.isView(value)) {
      return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
    }
    if (value instanceof ArrayBuffer) return new Uint8Array(value);
    throw new Error(`${name} is not a Uint8Array: ${typeof value}`);
  }

  _computeNodeKey(privateKey, publicKey) {
    const privKey = this._ensureUint8Array(privateKey, 'privateKey');
    const pubKey = this._ensureUint8Array(publicKey, 'publicKey');
    const sharedSecret = x25519.getSharedSecret(privKey, pubKey);
    return {
      privateKey: new Uint8Array(sharedSecret),
      publicKey: new Uint8Array(x25519.getPublicKey(sharedSecret))
    };
  }

  _computeInternalNodeKey(leftChild, rightChild) {
    if (leftChild.hasPrivateKey() && rightChild.hasPublicKey()) {
      try { return this._computeNodeKey(leftChild.privateKey, rightChild.publicKey); }
      catch (e) { console.error('[TBGDH] Node key error (L→R):', e); return null; }
    }
    if (rightChild.hasPrivateKey() && leftChild.hasPublicKey()) {
      try { return this._computeNodeKey(rightChild.privateKey, leftChild.publicKey); }
      catch (e) { console.error('[TBGDH] Node key error (R→L):', e); return null; }
    }
    return null;
  }

  buildTree(members, creatorId) {
    if (members.length === 0) throw new Error('Cannot build tree with no members');

    this.creatorId = creatorId;
    this.leaves.clear();
    this.nodes.clear();
    this.proxyBranches.clear();
    this.groupSecret = null;

    const leafNodes = members.map(member => {
      const leaf = new TBGDHNode(NodeType.LEAF, member.id);
      leaf.nodeId = this._generateNodeId();
      if (member.publicKey) {
        leaf.publicKey = member.publicKey instanceof Uint8Array
          ? member.publicKey : new Uint8Array(member.publicKey);
      }
      if (member.privateKey) {
        leaf.privateKey = member.privateKey instanceof Uint8Array
          ? member.privateKey : new Uint8Array(member.privateKey);
      }
      this.leaves.set(member.id, leaf);
      this.nodes.set(leaf.nodeId, leaf);
      return leaf;
    });

    this.root = this._buildTreeRecursive(leafNodes, leafNodes.length);
    this.version++;
    // Initial build is epoch 0
    this._deriveGroupSecret();
    return this.root;
  }

  _buildTreeRecursive(nodes, depth) {
    if (nodes.length === 1) { nodes[0].depth = depth; return nodes[0]; }

    const parentNodes = [];
    for (let i = 0; i < nodes.length; i += 2) {
      const left = nodes[i];
      const right = nodes[i + 1] || null;
      if (!right) { left.depth = depth; parentNodes.push(left); continue; }

      const internal = new TBGDHNode(NodeType.INTERNAL);
      internal.nodeId = this._generateNodeId();
      internal.left = left;
      internal.right = right;
      internal.depth = depth;
      left.parent = internal;
      right.parent = internal;

      const nodeKey = this._computeInternalNodeKey(left, right);
      if (nodeKey) {
        internal.privateKey = nodeKey.privateKey;
        internal.publicKey = nodeKey.publicKey;
      }
      this.nodes.set(internal.nodeId, internal);
      parentNodes.push(internal);
    }
    return this._buildTreeRecursive(parentNodes, depth - 1);
  }

  _verifySignedPreKeyInternal(signedPreKey, signingPublicKey) {
    try {
      const keyIdBytes = new Uint8Array(4);
      new DataView(keyIdBytes.buffer).setUint32(0, signedPreKey.key_id, false);
      const publicKeyBytes = hexToBytes(signedPreKey.public_key);
      const timestampBytes = new Uint8Array(8);
      new DataView(timestampBytes.buffer).setBigUint64(
        0, BigInt(signedPreKey.timestamp), false
      );

      const signaturePayload = new Uint8Array(
        keyIdBytes.length + publicKeyBytes.length + timestampBytes.length
      );
      signaturePayload.set(keyIdBytes);
      signaturePayload.set(publicKeyBytes, keyIdBytes.length);
      signaturePayload.set(
        timestampBytes, keyIdBytes.length + publicKeyBytes.length
      );

      return ed25519.verify(
        hexToBytes(signedPreKey.signature), signaturePayload, signingPublicKey
      );
    } catch (error) {
      console.error('[TBGDH] Signed pre-key verify error:', error);
      return false;
    }
  }

  async createProxyBranch(memberId, preKeyBundle, creatorPrivateKey) {
    const proxy = new ProxyBranchData();
    proxy.targetMemberId = memberId;
    proxy.creatorId = this.creatorId;
    proxy.timestamp = Date.now();

    const ephemeralPrivate = randomBytes(32);
    proxy.ephemeralPublicKey = x25519.getPublicKey(ephemeralPrivate);

    const targetIdentityKey = hexToBytes(preKeyBundle.identity_key);
    let targetPreKey = targetIdentityKey;

    if (preKeyBundle.signed_pre_key) {
      if (preKeyBundle.signing_public_key) {
        const sigPub = hexToBytes(preKeyBundle.signing_public_key);
        if (!this._verifySignedPreKeyInternal(preKeyBundle.signed_pre_key, sigPub)) {
          console.warn('[TBGDH] Signed pre-key verification failed');
        }
      }
      targetPreKey = hexToBytes(preKeyBundle.signed_pre_key.public_key);
      proxy.usedSignedPreKeyId = preKeyBundle.signed_pre_key.key_id;
    }

    let oneTimePreKey = null;
    if (preKeyBundle.one_time_pre_keys?.length > 0) {
      const otpk = preKeyBundle.one_time_pre_keys[0];
      oneTimePreKey = hexToBytes(otpk.public_key);
      proxy.usedPreKeyId = otpk.key_id;
    }

    const dh1 = x25519.getSharedSecret(ephemeralPrivate, targetIdentityKey);
    const dh2 = x25519.getSharedSecret(ephemeralPrivate, targetPreKey);

    let combinedDH;
    if (oneTimePreKey) {
      const dh3 = x25519.getSharedSecret(ephemeralPrivate, oneTimePreKey);
      combinedDH = new Uint8Array(dh1.length + dh2.length + dh3.length);
      combinedDH.set(dh1, 0);
      combinedDH.set(dh2, dh1.length);
      combinedDH.set(dh3, dh1.length + dh2.length);
    } else {
      combinedDH = new Uint8Array(dh1.length + dh2.length);
      combinedDH.set(dh1, 0);
      combinedDH.set(dh2, dh1.length);
    }

    const proxyKey = hkdf(
      sha256, combinedDH,
      new TextEncoder().encode(this.groupId),
      PROXY_AUTH_CONTEXT, 32
    );
    const branchKey = randomBytes(32);

    proxy.nonce = randomBytes(12);
    const associatedData = new TextEncoder().encode(
      `${this.groupId}:${memberId}:${proxy.timestamp}`
    );

    const cipher = chacha20poly1305(proxyKey, proxy.nonce);
    const ciphertextWithTag = new Uint8Array(branchKey.length + 16);
    ciphertextWithTag.set(branchKey);
    cipher.encrypt(
      ciphertextWithTag.subarray(0, branchKey.length),
      ciphertextWithTag, associatedData
    );

    proxy.encryptedBranchKey = ciphertextWithTag;

    const leaf = this.leaves.get(memberId);
    if (leaf) {
      proxy.pathToRoot = this._getPathToRoot(leaf);
      const branchPublicKey = x25519.getPublicKey(branchKey);
      leaf.publicKey = new Uint8Array(branchPublicKey);
      leaf.privateKey = new Uint8Array(branchKey);
      leaf.type = NodeType.PROXY;
      leaf.proxyData = proxy.serialize();
    }

    this.proxyBranches.set(memberId, proxy);
    this._recomputePathToRoot(leaf);
    return proxy;
  }

  verifyAndIntegrateProxy(proxyData, myKeys) {
    let ephemeralPublic = proxyData.ephemeralPublicKey;
    if (typeof ephemeralPublic === 'string') {
      ephemeralPublic = hexToBytes(ephemeralPublic);
    }
    if (!(ephemeralPublic instanceof Uint8Array)) {
      throw new Error('Invalid ephemeral public key in proxy data');
    }

    if (!myKeys.identityPrivate) {
      throw new Error('Identity private key is required for proxy verification');
    }

    const dh1 = x25519.getSharedSecret(myKeys.identityPrivate, ephemeralPublic);

    let dh2;
    if (proxyData.usedSignedPreKeyId != null) {
      if (!myKeys.signedPreKeyPrivate) {
        throw new Error(
          `Signed pre-key private key is required for proxy verification ` +
          `(key ID: ${proxyData.usedSignedPreKeyId}). ` +
          `Ensure pre-keys have been generated and stored before joining the group.`
        );
      }
      dh2 = x25519.getSharedSecret(myKeys.signedPreKeyPrivate, ephemeralPublic);
    } else {
      dh2 = x25519.getSharedSecret(myKeys.identityPrivate, ephemeralPublic);
    }

    let combinedDH;
    if (proxyData.usedPreKeyId != null) {
      if (!myKeys.oneTimePreKeyPrivate) {
        throw new Error(
          `One-time pre-key private key is required for proxy verification ` +
          `(key ID: ${proxyData.usedPreKeyId}). ` +
          `Ensure pre-keys have been generated and stored before joining the group.`
        );
      }
      const dh3 = x25519.getSharedSecret(myKeys.oneTimePreKeyPrivate, ephemeralPublic);
      combinedDH = new Uint8Array(dh1.length + dh2.length + dh3.length);
      combinedDH.set(dh1, 0);
      combinedDH.set(dh2, dh1.length);
      combinedDH.set(dh3, dh1.length + dh2.length);
    } else {
      combinedDH = new Uint8Array(dh1.length + dh2.length);
      combinedDH.set(dh1, 0);
      combinedDH.set(dh2, dh1.length);
    }

    const proxyKey = hkdf(
      sha256, combinedDH,
      new TextEncoder().encode(this.groupId),
      PROXY_AUTH_CONTEXT, 32
    );
    const associatedData = new TextEncoder().encode(
      `${this.groupId}:${proxyData.targetMemberId}:${proxyData.timestamp}`
    );

    let encryptedBranchKey = proxyData.encryptedBranchKey;
    if (typeof encryptedBranchKey === 'string') {
      encryptedBranchKey = new Uint8Array(
        cryptoUtils.base64ToArrayBuffer(encryptedBranchKey)
      );
    }
    if (!(encryptedBranchKey instanceof Uint8Array)) {
      throw new Error('Invalid encrypted branch key in proxy data');
    }

    let nonce = proxyData.nonce;
    if (typeof nonce === 'string') {
      nonce = new Uint8Array(cryptoUtils.base64ToArrayBuffer(nonce));
    }
    if (!(nonce instanceof Uint8Array)) {
      throw new Error('Invalid nonce in proxy data');
    }

    const cipher = chacha20poly1305(proxyKey, nonce);
    const plaintext = new Uint8Array(encryptedBranchKey.length - 16);

    try {
      cipher.decrypt(encryptedBranchKey, plaintext, associatedData);
    } catch (e) {
      throw new Error(
        'Proxy branch verification failed: authentication tag mismatch. ' +
        'This usually means the pre-key private keys do not match the public keys ' +
        'used during group creation.'
      );
    }

    return plaintext;
  }

  _getPathToRoot(node) {
    const path = [];
    let current = node;
    while (current) { path.push(current.nodeId); current = current.parent; }
    return path;
  }

  _recomputePathToRoot(startNode) {
    let current = startNode?.parent;
    while (current) {
      if (current.left && current.right) {
        const nodeKey = this._computeInternalNodeKey(current.left, current.right);
        if (nodeKey) {
          current.privateKey = nodeKey.privateKey;
          current.publicKey = nodeKey.publicKey;
        }
      }
      current = current.parent;
    }
    this._deriveGroupSecret();
  }

  _deriveGroupSecret() {
    if (!this.root?.privateKey || !(this.root.privateKey instanceof Uint8Array)) {
      this.groupSecret = null;
      return;
    }
    try {
      // Use epochVersion (membership epoch) not version (structural counter)
      const info = new TextEncoder().encode(
        `${GROUP_SECRET_CONTEXT}:${this.groupId}:${this.epochVersion}`
      );
      this.groupSecret = hkdf(
        sha256, this.root.privateKey, new Uint8Array(0), info, 32
      );
    } catch (error) {
      console.error('[TBGDH] Group secret derivation error:', error);
      this.groupSecret = null;
    }
  }

  getGroupSecret() { return this.groupSecret; }

  /**
   * Get the current epoch version (for use in message encryption AAD).
   */
  getEpochVersion() { return this.epochVersion; }

  deriveMessageKey(counter) {
    if (!this.groupSecret) throw new Error('Group secret not available');
    // Use epochVersion so message keys are stable within an epoch
    const info = new TextEncoder().encode(
      `${MESSAGE_KEY_CONTEXT}:${this.groupId}:${this.epochVersion}:${counter}`
    );
    return hkdf(sha256, this.groupSecret, new Uint8Array(0), info, 32);
  }

  /**
   * Derive a message key for a specific epoch.
   * Used during decryption to handle messages before re-encryption completes.
   * Requires the group secret to be derivable from the current root key at that epoch.
   * After a membership change the old epoch's secret cannot be rederived from the
   * new root — this is intentional. Once re-encryption is complete, all messages
   * carry the current epochVersion and this falls back to the normal path.
   */
  deriveMessageKeyForEpoch(counter, epoch) {
    if (!this.groupSecret) throw new Error('Group secret not available');
    // If the requested epoch matches current, use normal derivation
    if (epoch === this.epochVersion) {
      return this.deriveMessageKey(counter);
    }
    // Cannot derive keys for old epochs after membership change —
    // this path should only be hit if re-encryption hasn't completed yet.
    throw new Error(
      `Cannot derive key for epoch ${epoch}: current epoch is ${this.epochVersion}. ` +
      `Message history must be re-encrypted after membership changes.`
    );
  }

  addMember(member) {
    if (this.leaves.has(member.id)) {
      throw new Error(`Member ${member.id} already in tree`);
    }

    const newLeaf = new TBGDHNode(NodeType.LEAF, member.id);
    newLeaf.nodeId = this._generateNodeId();
    if (member.publicKey) {
      newLeaf.publicKey = member.publicKey instanceof Uint8Array
        ? member.publicKey : new Uint8Array(member.publicKey);
    }
    if (member.privateKey) {
      newLeaf.privateKey = member.privateKey instanceof Uint8Array
        ? member.privateKey : new Uint8Array(member.privateKey);
    }

    const leaves = Array.from(this.leaves.values());
    if (leaves.length === 0) {
      this.root = newLeaf;
      this.leaves.set(member.id, newLeaf);
      this.nodes.set(newLeaf.nodeId, newLeaf);
      this.version++;
      this.epochVersion++;
      this._deriveGroupSecret();
      return newLeaf;
    }

    let insertionParent = this._findInsertionPoint();
    if (insertionParent === this.root && !this.root.isInternal()) {
      const newRoot = new TBGDHNode(NodeType.INTERNAL);
      newRoot.nodeId = this._generateNodeId();
      newRoot.left = this.root;
      newRoot.right = newLeaf;
      this.root.parent = newRoot;
      newLeaf.parent = newRoot;
      this.root = newRoot;
      this.nodes.set(newRoot.nodeId, newRoot);
    } else {
      const newInternal = new TBGDHNode(NodeType.INTERNAL);
      newInternal.nodeId = this._generateNodeId();
      if (insertionParent.right) {
        newInternal.left = insertionParent.right;
        newInternal.right = newLeaf;
        insertionParent.right.parent = newInternal;
        insertionParent.right = newInternal;
      } else {
        insertionParent.right = newLeaf;
      }
      newInternal.parent = insertionParent;
      newLeaf.parent = newInternal;
      this.nodes.set(newInternal.nodeId, newInternal);
    }

    this.leaves.set(member.id, newLeaf);
    this.nodes.set(newLeaf.nodeId, newLeaf);
    this._recomputePathToRoot(newLeaf);
    this.version++;
    // Membership changed — new epoch
    this.epochVersion++;
    this._deriveGroupSecret();
    return newLeaf;
  }

  _findInsertionPoint() {
    if (!this.root) return null;
    let current = this.root;
    while (current.right && current.right.isInternal()) current = current.right;
    return current;
  }

  removeMember(memberId) {
    const leaf = this.leaves.get(memberId);
    if (!leaf) throw new Error(`Member ${memberId} not in tree`);

    const parent = leaf.parent;
    if (!parent) {
      this.root = null;
      this.leaves.delete(memberId);
      this.nodes.delete(leaf.nodeId);
      this.groupSecret = null;
      this.version++;
      this.epochVersion++;
      return;
    }

    const sibling = parent.left === leaf ? parent.right : parent.left;
    const grandparent = parent.parent;

    if (!grandparent) {
      this.root = sibling;
      sibling.parent = null;
    } else {
      if (grandparent.left === parent) grandparent.left = sibling;
      else grandparent.right = sibling;
      sibling.parent = grandparent;
    }

    this.leaves.delete(memberId);
    this.nodes.delete(leaf.nodeId);
    this.nodes.delete(parent.nodeId);
    this.proxyBranches.delete(memberId);
    this._recomputePathToRoot(sibling);
    this.version++;
    // Membership changed — new epoch
    this.epochVersion++;
    this._deriveGroupSecret();
  }

  serialize(includePrivate = false) {
    const serializeNode = (node) => {
      if (!node) return null;
      const data = node.serialize(includePrivate);
      if (node.left) data.left = serializeNode(node.left);
      if (node.right) data.right = serializeNode(node.right);
      return data;
    };

    const proxyBranches = {};
    for (const [memberId, proxy] of this.proxyBranches) {
      proxyBranches[memberId] = proxy.serialize();
    }

    return {
      groupId: this.groupId,
      version: this.version,
      epochVersion: this.epochVersion,
      tbgdhVersion: TBGDH_VERSION,
      creatorId: this.creatorId,
      root: serializeNode(this.root),
      proxyBranches,
      nextNodeId: this.nextNodeId
    };
  }

  static deserialize(data) {
    const tree = new TBGDHTree(data.groupId);
    tree.version = data.version;
    tree.epochVersion = data.epochVersion ?? 0;
    tree.creatorId = data.creatorId;
    tree.nextNodeId = data.nextNodeId;

    const deserializeNode = (nodeData, parent = null) => {
      if (!nodeData) return null;
      const node = TBGDHNode.deserialize(nodeData);
      node.parent = parent;
      if (nodeData.left) node.left = deserializeNode(nodeData.left, node);
      if (nodeData.right) node.right = deserializeNode(nodeData.right, node);
      tree.nodes.set(node.nodeId, node);
      if ((node.isLeaf() || node.isProxy()) && node.memberId) {
        tree.leaves.set(node.memberId, node);
      }
      return node;
    };

    tree.root = deserializeNode(data.root);

    if (data.proxyBranches) {
      for (const [memberId, proxyData] of Object.entries(data.proxyBranches)) {
        tree.proxyBranches.set(memberId, ProxyBranchData.deserialize(proxyData));
      }
    }

    tree._deriveGroupSecret();
    return tree;
  }

  getTreeSummary() {
    const countNodes = (node) => {
      if (!node) return { leaves: 0, internal: 0, proxy: 0 };
      const c = { leaves: 0, internal: 0, proxy: 0 };
      if (node.isLeaf()) c.leaves = 1;
      else if (node.isProxy()) c.proxy = 1;
      else if (node.isInternal()) c.internal = 1;
      if (node.left) {
        const lc = countNodes(node.left);
        c.leaves += lc.leaves; c.internal += lc.internal; c.proxy += lc.proxy;
      }
      if (node.right) {
        const rc = countNodes(node.right);
        c.leaves += rc.leaves; c.internal += rc.internal; c.proxy += rc.proxy;
      }
      return c;
    };
    const counts = countNodes(this.root);
    return {
      groupId: this.groupId, version: this.version,
      epochVersion: this.epochVersion,
      memberCount: this.leaves.size,
      proxyCount: this.proxyBranches.size,
      hasGroupSecret: this.groupSecret !== null,
      nodeCounts: counts,
      rootHasPrivateKey: this.root?.hasPrivateKey() || false
    };
  }

  // Sync methods
  initializeSyncManager(localMemberId, localPrivateKey) {
    if (!this.syncManager) {
      this.syncManager = new BranchSyncManager(this.groupId, localMemberId);
    }
    const memberPublicKeys = new Map();
    for (const [memberId, leaf] of this.leaves) {
      if (leaf.hasPublicKey()) memberPublicKeys.set(memberId, leaf.publicKey);
    }
    this.syncManager.initializeSyncChannels(memberPublicKeys, localPrivateKey);
    this._registerPendingProxyBranches();
    return this.syncManager;
  }

  _registerPendingProxyBranches() {
    if (!this.syncManager) return;
    for (const [memberId] of this.proxyBranches) {
      const leaf = this.leaves.get(memberId);
      if (leaf?.isProxy()) {
        this.syncManager.registerPendingBranch(
          leaf.nodeId, memberId, leaf.publicKey
        );
      }
    }
  }

  getComputabilityForMember(memberId) {
    const results = [];
    const memberLeaf = this.leaves.get(memberId);
    if (!memberLeaf) return results;

    let current = memberLeaf.parent;
    let hasPrivateKey = memberLeaf.hasPrivateKey();

    while (current) {
      const canCompute = hasPrivateKey &&
        current.left?.hasPublicKey() && current.right?.hasPublicKey();
      results.push({
        nodeId: current.nodeId, canCompute,
        reason: canCompute ? 'Has keys' :
          hasPrivateKey ? 'Missing sibling' : 'No private key'
      });
      hasPrivateKey = canCompute;
      current = current.parent;
    }
    return results;
  }

  computeLocalBranches(localMemberId) {
    const computed = [];
    const memberLeaf = this.leaves.get(localMemberId);
    if (!memberLeaf?.hasPrivateKey()) return computed;

    let current = memberLeaf.parent;
    while (current) {
      if (current.left && current.right) {
        const nodeKey = this._computeInternalNodeKey(current.left, current.right);
        if (nodeKey && (!current.hasPrivateKey() ||
          bytesToHex(current.privateKey) !== bytesToHex(nodeKey.privateKey))) {
          current.privateKey = nodeKey.privateKey;
          current.publicKey = nodeKey.publicKey;
          const affectedNodes = [];
          let affected = current.parent;
          while (affected) { affectedNodes.push(affected.nodeId); affected = affected.parent; }
          computed.push({
            nodeId: current.nodeId,
            publicKey: nodeKey.publicKey,
            privateKey: nodeKey.privateKey,
            affectedNodes
          });
        }
      }
      current = current.parent;
    }
    this._deriveGroupSecret();
    return computed;
  }

  applyBranchPropagation(event, privateKey = null) {
    const node = this.nodes.get(event.targetNodeId);
    if (!node) return false;

    const publicKey = hexToBytes(event.branchPublicKey);
    node.publicKey = publicKey;
    if (privateKey) node.privateKey = privateKey;
    this._recomputePathToRoot(node);

    if (this.syncManager) {
      this.syncManager.resolveBranch(
        event.targetNodeId, event.senderId, publicKey, privateKey
      );
    }
    return true;
  }

  createSyncMessages(computedBranches) {
    if (!this.syncManager) return [];
    const allMessages = [];
    for (const branch of computedBranches) {
      const messages = this.syncManager.createBranchPropagationMessages(
        branch.nodeId, branch.publicKey, branch.privateKey,
        this.version, branch.affectedNodes
      );
      allMessages.push(...messages);
    }
    return allMessages;
  }

  processSyncMessage(encryptedMessage) {
    if (!this.syncManager) return null;
    try {
      const event = this.syncManager.processSyncMessage(encryptedMessage);
      if (event?.eventType === SyncEventType.BRANCH_COMPUTED) {
        const resolved = this.syncManager.resolvedBranches.get(event.targetNodeId);
        this.applyBranchPropagation(event, resolved?.privateKey || null);
      }
      return event;
    } catch (err) {
      console.error('[TBGDH] Sync message processing error:', err);
      return null;
    }
  }

  handleMemberOnline(memberId, verifiedPrivateKey) {
    const leaf = this.leaves.get(memberId);
    if (!leaf) return;

    leaf.privateKey = verifiedPrivateKey;
    leaf.publicKey = x25519.getPublicKey(verifiedPrivateKey);
    leaf.type = NodeType.LEAF;
    leaf.proxyData = null;
    this.proxyBranches.delete(memberId);
    this._recomputePathToRoot(leaf);

    if (this.syncManager) {
      this.syncManager.resolveBranch(
        leaf.nodeId, memberId, leaf.publicKey, leaf.privateKey
      );
    }
    this.version++;
  }

  getSyncStatus() {
    if (!this.syncManager) return { initialized: false };
    return {
      initialized: true,
      pendingBranches: this.syncManager.pendingBranches.size,
      resolvedBranches: this.syncManager.resolvedBranches.size,
      syncChannels: this.syncManager.syncChannels.size,
      ...this.syncManager.exportState()
    };
  }
}