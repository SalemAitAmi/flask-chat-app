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
      lastSyncVersion: tree.version,
      // Plaintext message history for re-encryption: [{plaintext, counter}]
      messageHistory: []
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
        messageCounter: 0, lastSyncVersion: tree.version,
        messageHistory: []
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
    const encrypted = this.manager.encryptGroupMessage(groupId, message, conv.messageCounter);
    // Record plaintext for potential re-encryption after membership change
    conv.messageHistory.push({ plaintext: message, counter: conv.messageCounter });
    conv.messageCounter++;
    return encrypted;
  }

  decryptMessage(groupId, encryptedMessage) {
    return this.manager.decryptGroupMessage(encryptedMessage);
  }

  async addMember(groupId, member, preKeyBundle = null) {
    const conv = this.conversations.get(groupId);
    if (!conv) throw new Error(`Group ${groupId} not initialized`);
    const myPrivateKey = conv.tree.leaves.get(conv.myId)?.privateKey;
    await this.manager.handleMemberJoin(groupId, member, preKeyBundle, myPrivateKey);
    // Tree epoch changed — re-encrypt all stored history
    return this._reEncryptHistory(groupId);
  }

  removeMember(groupId, memberId) {
    const conv = this.conversations.get(groupId);
    if (!conv) throw new Error(`Group ${groupId} not initialized`);
    this.manager.handleMemberLeave(groupId, memberId);
    // Tree epoch changed — re-encrypt all stored history
    return this._reEncryptHistory(groupId);
  }

  /**
   * Re-encrypt all stored message history under the new epoch's group secret.
   * Returns the array of new encrypted message objects to be persisted server-side.
   * @param {string} groupId
   * @returns {Array} New encrypted messages
   */
  _reEncryptHistory(groupId) {
    const conv = this.conversations.get(groupId);
    if (!conv || conv.messageHistory.length === 0) return [];

    try {
      const reEncrypted = this.manager.reEncryptMessages(groupId, conv.messageHistory);
      console.log(
        `[GroupCrypto] Re-encrypted ${reEncrypted.length} messages for group ${groupId} ` +
        `under epoch ${this.manager.getTree(groupId).getEpochVersion()}`
      );
      return reEncrypted;
    } catch (err) {
      console.error(`[GroupCrypto] Re-encryption failed for group ${groupId}:`, err);
      return [];
    }
  }

  /**
   * Load message history from server records so re-encryption can work.
   * Call this after decrypting existing messages on chat load.
   * @param {string} groupId
   * @param {Array<{plaintext: string, counter: number}>} messages
   */
  loadMessageHistory(groupId, messages) {
    const conv = this.conversations.get(groupId);
    if (!conv) return;
    conv.messageHistory = messages.filter(m => m.plaintext != null);
  }

  /**
   * Get the re-encrypted form of all messages under a specific epoch.
   * Used when receiving a membership update from another member.
   * @param {string} groupId
   * @param {Array<{plaintext: string, counter: number}>} decryptedMessages
   * @returns {Array} Re-encrypted messages under current epoch
   */
  reEncryptAfterUpdate(groupId, decryptedMessages) {
    const conv = this.conversations.get(groupId);
    if (!conv) throw new Error(`Group ${groupId} not initialized`);
    // Merge with stored history (deduplicate by counter)
    const byCounter = new Map(conv.messageHistory.map(m => [m.counter, m]));
    for (const m of decryptedMessages) {
      if (m.plaintext != null) byCounter.set(m.counter, m);
    }
    conv.messageHistory = Array.from(byCounter.values()).sort((a, b) => a.counter - b.counter);
    return this._reEncryptHistory(groupId);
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