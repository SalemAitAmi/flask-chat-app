/**
 * TBGDH Group Manager for coordinating tree operations.
 * @module crypto/tbgdh-manager
 */

import { chacha20poly1305 } from '@noble/ciphers/chacha';
import { randomBytes } from '@noble/hashes/utils';
import * as cryptoUtils from './utils.js';
import { NodeType } from './tbgdh-constants.js';
import { TBGDHTree } from './tbgdh-tree.js';

export class TBGDHGroupManager {
  constructor() {
    this.trees = new Map();
    this.pendingUpdates = new Map();
  }

  async createGroup(groupId, members, creatorId, creatorKeyPair) {
    let creatorFound = false;
    for (const member of members) {
      if (member.id === creatorId) {
        member.privateKey = member.privateKey instanceof Uint8Array
          ? member.privateKey : new Uint8Array(member.privateKey);
        member.publicKey = member.publicKey instanceof Uint8Array
          ? member.publicKey : new Uint8Array(member.publicKey);
        if (!member.privateKey || member.privateKey.length === 0) {
          member.privateKey = creatorKeyPair.privateKey instanceof Uint8Array
            ? creatorKeyPair.privateKey : new Uint8Array(creatorKeyPair.privateKey);
        }
        creatorFound = true;
        break;
      }
    }

    if (!creatorFound) {
      members.push({
        id: creatorId,
        publicKey: creatorKeyPair.publicKey instanceof Uint8Array
          ? creatorKeyPair.publicKey : new Uint8Array(creatorKeyPair.publicKey),
        privateKey: creatorKeyPair.privateKey instanceof Uint8Array
          ? creatorKeyPair.privateKey : new Uint8Array(creatorKeyPair.privateKey)
      });
    }

    const tree = new TBGDHTree(groupId);
    tree.buildTree(members, creatorId);
    this.trees.set(groupId, tree);
    return tree;
  }

  async setupProxyBranches(groupId, preKeyBundles, creatorPrivateKey) {
    const tree = this.trees.get(groupId);
    if (!tree) throw new Error(`Group ${groupId} not found`);

    const errors = [];
    for (const [memberId, bundle] of preKeyBundles) {
      const leaf = tree.leaves.get(memberId);
      if (leaf && leaf.hasPrivateKey() && leaf.type !== NodeType.PROXY) continue;
      try {
        await tree.createProxyBranch(memberId, bundle, creatorPrivateKey);
      } catch (err) {
        console.error(`[TBGDHManager] Proxy branch error for ${memberId}:`, err);
        errors.push({ memberId, error: err.message });
      }
    }
    if (errors.length > 0) {
      console.warn(`[TBGDHManager] ${errors.length} proxy branch errors in group ${groupId}`);
    }
  }

  getTree(groupId) {
    return this.trees.get(groupId) || null;
  }

  processUpdate(groupId, updateData, myKeys) {
    let tree = this.trees.get(groupId);

    if (!tree) {
      try {
        tree = TBGDHTree.deserialize(updateData.tree);
        this.trees.set(groupId, tree);
      } catch (err) {
        throw new Error(`Failed to deserialize tree for group ${groupId}: ${err.message}`);
      }
    }

    const myId = myKeys.memberId;
    if (tree.proxyBranches.has(myId)) {
      const proxyData = tree.proxyBranches.get(myId);

      // Validate that we have the keys needed for verification
      if (proxyData.usedSignedPreKeyId != null && !myKeys.signedPreKeyPrivate) {
        throw new Error(
          `Cannot verify proxy branch: missing signed pre-key private for ID ` +
          `${proxyData.usedSignedPreKeyId}. Ensure pre-keys are generated and stored.`
        );
      }

      const branchKey = tree.verifyAndIntegrateProxy(proxyData, myKeys);

      const myLeaf = tree.leaves.get(myId);
      if (myLeaf) {
        myLeaf.privateKey = branchKey;
        myLeaf.type = NodeType.LEAF;
        myLeaf.proxyData = null;
      }
      tree.proxyBranches.delete(myId);
      tree._recomputePathToRoot(myLeaf);
    }

    return tree;
  }

  encryptGroupMessage(groupId, message, counter) {
    const tree = this.trees.get(groupId);
    if (!tree) throw new Error(`Group ${groupId} not found`);
    if (!tree.getGroupSecret()) {
      throw new Error(
        `Group ${groupId} has no group secret - cannot encrypt. ` +
        `Tree summary: ${JSON.stringify(tree.getTreeSummary())}`
      );
    }

    const messageKey = tree.deriveMessageKey(counter);
    const nonce = randomBytes(12);
    const plaintext = new TextEncoder().encode(message);
    const associatedData = new TextEncoder().encode(
      `${groupId}:${tree.version}:${counter}`
    );

    const cipher = chacha20poly1305(messageKey, nonce);
    const ciphertextWithTag = new Uint8Array(plaintext.length + 16);
    ciphertextWithTag.set(plaintext);
    cipher.encrypt(
      ciphertextWithTag.subarray(0, plaintext.length),
      ciphertextWithTag, associatedData
    );

    return {
      groupId,
      treeVersion: tree.version,
      counter,
      ciphertext: cryptoUtils.arrayBufferToBase64(ciphertextWithTag),
      nonce: cryptoUtils.arrayBufferToBase64(nonce),
      algorithm: 'ChaCha20-Poly1305-TBGDH'
    };
  }

  decryptGroupMessage(encryptedMessage) {
    const tree = this.trees.get(encryptedMessage.groupId);
    if (!tree) throw new Error(`Group ${encryptedMessage.groupId} not found`);

    if (encryptedMessage.treeVersion !== tree.version) {
      console.warn(
        `Tree version mismatch: message=${encryptedMessage.treeVersion}, local=${tree.version}`
      );
    }

    const messageKey = tree.deriveMessageKey(encryptedMessage.counter);
    const nonce = new Uint8Array(
      cryptoUtils.base64ToArrayBuffer(encryptedMessage.nonce)
    );
    const ciphertextWithTag = new Uint8Array(
      cryptoUtils.base64ToArrayBuffer(encryptedMessage.ciphertext)
    );
    const associatedData = new TextEncoder().encode(
      `${encryptedMessage.groupId}:${encryptedMessage.treeVersion}:${encryptedMessage.counter}`
    );

    try {
      const cipher = chacha20poly1305(messageKey, nonce);
      const plaintext = new Uint8Array(ciphertextWithTag.length - 16);
      cipher.decrypt(ciphertextWithTag, plaintext, associatedData);
      return new TextDecoder().decode(plaintext);
    } catch (err) {
      throw new Error(`Group message decryption failed: ${err.message}`);
    }
  }

  exportTreeState(groupId) {
    const tree = this.trees.get(groupId);
    if (!tree) throw new Error(`Group ${groupId} not found`);
    return {
      type: 'tree_state',
      tree: tree.serialize(false),
      timestamp: Date.now()
    };
  }

  async handleMemberJoin(groupId, member, preKeyBundle = null, myPrivateKey = null) {
    const tree = this.trees.get(groupId);
    if (!tree) throw new Error(`Group ${groupId} not found`);

    tree.addMember(member);
    if (preKeyBundle && myPrivateKey) {
      try {
        await tree.createProxyBranch(member.id, preKeyBundle, myPrivateKey);
      } catch (err) {
        console.error(`[TBGDHManager] Proxy for new member ${member.id}:`, err);
      }
    }
  }

  handleMemberLeave(groupId, memberId) {
    const tree = this.trees.get(groupId);
    if (!tree) throw new Error(`Group ${groupId} not found`);
    tree.removeMember(memberId);
  }

  initializeSync(groupId, localMemberId, localPrivateKey) {
    const tree = this.trees.get(groupId);
    if (!tree) {
      console.warn(`[TBGDHManager] Cannot initialize sync: group ${groupId} not found`);
      return null;
    }
    return tree.initializeSyncManager(localMemberId, localPrivateKey);
  }

  computeAndPropagateBranches(groupId, localMemberId) {
    const tree = this.trees.get(groupId);
    if (!tree) throw new Error(`Group ${groupId} not found`);

    const computedBranches = tree.computeLocalBranches(localMemberId);
    const syncMessages = tree.createSyncMessages(computedBranches);

    return {
      computedBranches,
      syncMessages,
      hasGroupSecret: tree.getGroupSecret() !== null,
      treeSummary: tree.getTreeSummary()
    };
  }

  processSyncMessage(groupId, encryptedMessage) {
    const tree = this.trees.get(groupId);
    if (!tree) {
      console.warn(`[TBGDHManager] Cannot process sync: group ${groupId} not found`);
      return null;
    }
    try {
      return tree.processSyncMessage(encryptedMessage);
    } catch (err) {
      console.error(`[TBGDHManager] Sync message error for ${groupId}:`, err);
      return null;
    }
  }

  handleMemberOnline(groupId, memberId, verifiedPrivateKey) {
    const tree = this.trees.get(groupId);
    if (!tree) throw new Error(`Group ${groupId} not found`);

    tree.handleMemberOnline(memberId, verifiedPrivateKey);

    if (tree.syncManager && tree.syncManager.localMemberId === memberId) {
      const computedBranches = tree.computeLocalBranches(memberId);
      const syncMessages = tree.createSyncMessages(computedBranches);
      return {
        computedBranches, syncMessages,
        hasGroupSecret: tree.getGroupSecret() !== null
      };
    }

    return {
      computedBranches: [], syncMessages: [],
      hasGroupSecret: tree.getGroupSecret() !== null
    };
  }

  getSyncStatus(groupId) {
    const tree = this.trees.get(groupId);
    if (!tree) return { groupFound: false };
    return {
      groupFound: true,
      treeSummary: tree.getTreeSummary(),
      syncStatus: tree.getSyncStatus()
    };
  }

  exportFullState(groupId, includePrivate = false) {
    const tree = this.trees.get(groupId);
    if (!tree) throw new Error(`Group ${groupId} not found`);
    return {
      type: 'full_state',
      tree: tree.serialize(includePrivate),
      syncStatus: tree.getSyncStatus(),
      timestamp: Date.now()
    };
  }
}

export const tbgdhManager = new TBGDHGroupManager();