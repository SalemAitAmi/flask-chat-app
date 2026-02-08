/**
 * Group chat E2E encryption using TBGDH.
 * @module crypto/group
 */

import * as cryptoUtils from './utils.js';
import { tbgdhManager } from './tbgdh.js';

export class GroupChatCrypto {
  constructor() {
    this.conversations = new Map();
    this.manager = tbgdhManager;
  }

  async initializeGroup(groupId, members, myKeyPair, preKeyBundles = new Map()) {
    console.log(`[GroupCrypto] Initializing group ${groupId} with ${members.length} members`);

    const myId = members.find(m =>
      cryptoUtils.bytesToHex(m.publicKey) === cryptoUtils.bytesToHex(myKeyPair.publicKey)
    )?.id;
    if (!myId) throw new Error('Current user not found in member list');

    const tree = await this.manager.createGroup(groupId, members, myId, myKeyPair);
    if (preKeyBundles.size > 0) {
      await this.manager.setupProxyBranches(groupId, preKeyBundles, myKeyPair.privateKey);
    }

    this.conversations.set(groupId, {
      groupId, myId, tree, messageCounter: 0,
      lastSyncVersion: tree.version
    });

    console.log(`[GroupCrypto] Group ${groupId} initialized:`, tree.getTreeSummary());
    return {
      success: true,
      treeState: this.manager.exportTreeState(groupId),
      groupSecret: !!tree.getGroupSecret()
    };
  }

  async joinGroup(groupId, treeState, myKeys) {
    console.log(`[GroupCrypto] Joining group ${groupId}`);
    try {
      const tree = this.manager.processUpdate(groupId, treeState, myKeys);
      this.conversations.set(groupId, {
        groupId, myId: myKeys.memberId, tree,
        messageCounter: 0, lastSyncVersion: tree.version
      });
      console.log(`[GroupCrypto] Joined group ${groupId}:`, tree.getTreeSummary());
      return { success: true, hasGroupSecret: tree.getGroupSecret() !== null };
    } catch (err) {
      console.error(`[GroupCrypto] Failed to join group ${groupId}:`, err);
      throw err;
    }
  }

  encryptMessage(groupId, message) {
    const conv = this.conversations.get(groupId);
    if (!conv) throw new Error(`Group ${groupId} not initialized`);
    return this.manager.encryptGroupMessage(groupId, message, conv.messageCounter++);
  }

  decryptMessage(groupId, encryptedMessage) {
    return this.manager.decryptGroupMessage(encryptedMessage);
  }

  async addMember(groupId, member, preKeyBundle = null) {
    const conv = this.conversations.get(groupId);
    if (!conv) throw new Error(`Group ${groupId} not initialized`);
    const myPrivateKey = conv.tree.leaves.get(conv.myId)?.privateKey;
    await this.manager.handleMemberJoin(groupId, member, preKeyBundle, myPrivateKey);
  }

  removeMember(groupId, memberId) {
    this.manager.handleMemberLeave(groupId, memberId);
  }

  getTreeState(groupId) {
    return this.manager.exportTreeState(groupId);
  }

  processTreeUpdate(groupId, updateData, myKeys) {
    try {
      this.manager.processUpdate(groupId, updateData, myKeys);
      const conv = this.conversations.get(groupId);
      if (conv) conv.lastSyncVersion = this.manager.getTree(groupId).version;
    } catch (err) {
      console.error(`[GroupCrypto] Tree update error for ${groupId}:`, err);
    }
  }

  hasGroupSecret(groupId) {
    try {
      const tree = this.manager.getTree(groupId);
      if (!tree) return false;
      return tree.getGroupSecret() !== null;
    } catch {
      return false;
    }
  }

  getGroupSummary(groupId) {
    try {
      const tree = this.manager.getTree(groupId);
      if (!tree) return null;
      return tree.getTreeSummary();
    } catch {
      return null;
    }
  }
}