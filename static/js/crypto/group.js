/**
 * Group chat E2E encryption class using TBGDH.
 * Handles group conversation state and key management.
 * @module crypto/group
 */

import * as cryptoUtils from './utils.js';
import { TBGDHTree, TBGDHGroupManager, tbgdhManager, ProxyBranchData } from './tbgdh.js';

/**
 * GroupChatCrypto class for managing E2E encryption in group chats.
 * Uses TBGDH for asynchronous group key agreement.
 */
export class GroupChatCrypto {
    constructor() {
        this.conversations = new Map(); // groupId -> conversation state
        this.manager = tbgdhManager;
    }

    /**
     * Initialize a new group chat.
     * @param {string} groupId - Unique group identifier
     * @param {Array<Object>} members - Array of {id, publicKey}
     * @param {Object} myKeyPair - My identity key pair
     * @param {Map<string, Object>} preKeyBundles - Pre-key bundles for offline members
     * @returns {Promise<Object>} Initialization result with tree state
     */
    async initializeGroup(groupId, members, myKeyPair, preKeyBundles = new Map()) {
        console.log(`[GroupCrypto] Initializing group ${groupId} with ${members.length} members`);
        
        const myId = members.find(m => 
            cryptoUtils.bytesToHex(m.publicKey) === cryptoUtils.bytesToHex(myKeyPair.publicKey)
        )?.id;
        
        if (!myId) {
            throw new Error('Current user not found in member list');
        }

        // Create tree with initial members
        const tree = await this.manager.createGroup(groupId, members, myId, myKeyPair);

        // Setup proxy branches for offline members
        if (preKeyBundles.size > 0) {
            await this.manager.setupProxyBranches(groupId, preKeyBundles, myKeyPair.privateKey);
        }

        // Store conversation state
        this.conversations.set(groupId, {
            groupId,
            myId,
            tree,
            messageCounter: 0,
            lastSyncVersion: tree.version
        });

        console.log(`[GroupCrypto] Group ${groupId} initialized:`, tree.getTreeSummary());

        return {
            success: true,
            treeState: this.manager.exportTreeState(groupId),
            groupSecret: tree.getGroupSecret() ? true : false
        };
    }

    /**
     * Join an existing group using received tree state.
     * @param {string} groupId
     * @param {Object} treeState - Received tree state
     * @param {Object} myKeys - My key material
     * @returns {Object} Join result
     */
    async joinGroup(groupId, treeState, myKeys) {
        console.log(`[GroupCrypto] Joining group ${groupId}`);

        const tree = this.manager.processUpdate(groupId, treeState, myKeys);

        this.conversations.set(groupId, {
            groupId,
            myId: myKeys.memberId,
            tree,
            messageCounter: 0,
            lastSyncVersion: tree.version
        });

        console.log(`[GroupCrypto] Joined group ${groupId}:`, tree.getTreeSummary());

        return {
            success: true,
            hasGroupSecret: tree.getGroupSecret() !== null
        };
    }

    /**
     * Encrypt a message for the group.
     * @param {string} groupId
     * @param {string} message
     * @returns {Object} Encrypted message object
     */
    encryptMessage(groupId, message) {
        const convState = this.conversations.get(groupId);
        if (!convState) {
            throw new Error(`Group ${groupId} not initialized`);
        }

        const counter = conv

State.messageCounter++;
        return this.manager.encryptGroupMessage(groupId, message, counter);
    }

    /**
     * Decrypt a group message.
     * @param {string} groupId
     * @param {Object} encryptedMessage
     * @returns {string} Decrypted message
     */
    decryptMessage(groupId, encryptedMessage) {
        return this.manager.decryptGroupMessage(encryptedMessage);
    }

    /**
     * Add a member to the group.
     * @param {string} groupId
     * @param {Object} member - {id, publicKey}
     * @param {Object|null} preKeyBundle - For offline member
     */
    async addMember(groupId, member, preKeyBundle = null) {
        const convState = this.conversations.get(groupId);
        if (!convState) {
            throw new Error(`Group ${groupId} not initialized`);
        }

        const myPrivateKey = convState.tree.leaves.get(convState.myId)?.privateKey;
        await this.manager.handleMemberJoin(groupId, member, preKeyBundle, myPrivateKey);
        
        console.log(`[GroupCrypto] Added member ${member.id} to group ${groupId}`);
    }

    /**
     * Remove a member from the group.
     * @param {string} groupId
     * @param {string} memberId
     */
    removeMember(groupId, memberId) {
        this.manager.handleMemberLeave(groupId, memberId);
        console.log(`[GroupCrypto] Removed member ${memberId} from group ${groupId}`);
    }

    /**
     * Get current tree state for synchronization.
     * @param {string} groupId
     * @returns {Object}
     */
    getTreeState(groupId) {
        return this.manager.exportTreeState(groupId);
    }

    /**
     * Process a tree update from another member.
     * @param {string} groupId
     * @param {Object} updateData
     * @param {Object} myKeys
     */
    processTreeUpdate(groupId, updateData, myKeys) {
        this.manager.processUpdate(groupId, updateData, myKeys);
        
        const convState = this.conversations.get(groupId);
        if (convState) {
            convState.lastSyncVersion = this.manager.getTree(groupId).version;
        }
    }

    /**
     * Check if group has computable group secret.
     * @param {string} groupId
     * @returns {boolean}
     */
    hasGroupSecret(groupId) {
        const tree = this.manager.getTree(groupId);
        return tree?.getGroupSecret() !== null;
    }

    /**
     * Get group summary for debugging.
     * @param {string} groupId
     * @returns {Object|null}
     */
    getGroupSummary(groupId) {
        const tree = this.manager.getTree(groupId);
        return tree?.getTreeSummary() || null;
    }

    // Delegate pre-key methods to cryptoUtils for backward compatibility
    generateSignedPreKey(passphrase, identityPrivateKey, keyId) {
        return cryptoUtils.generateSignedPreKey(passphrase, identityPrivateKey, keyId);
    }

    generateOneTimePreKeys(passphrase, startId, count) {
        return cryptoUtils.generateOneTimePreKeys(passphrase, startId, count);
    }

    storePreKeysLocally(signedPreKey, oneTimePreKeys) {
        return cryptoUtils.storePreKeysLocally(signedPreKey, oneTimePreKeys);
    }

    getStoredPrivateKey(type, keyId) {
        return cryptoUtils.getStoredPrivateKey(type, keyId);
    }

    removeUsedOneTimeKey(keyId) {
        return cryptoUtils.removeUsedOneTimeKey(keyId);
    }

    verifySignedPreKey(signedPreKey, identityPublicKey) {
        return cryptoUtils.verifySignedPreKey(signedPreKey, identityPublicKey);
    }

    clearStoredPreKeys() {
        return cryptoUtils.clearStoredPreKeys();
    }
}