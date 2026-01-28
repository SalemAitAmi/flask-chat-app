/**
 * TBGDH Synchronization protocol for branch propagation.
 * Handles secure communication between group members for key updates.
 * @module crypto/tbgdh-sync
 */

import { x25519 } from '@noble/curves/ed25519';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import { chacha20poly1305 } from '@noble/ciphers/chacha';
import { bytesToHex, hexToBytes, randomBytes } from '@noble/hashes/utils';
import * as cryptoUtils from './utils.js';
import { 
    SyncEventType, 
    SYNC_CHANNEL_CONTEXT, 
    BRANCH_PROPAGATION_CONTEXT 
} from './tbgdh-constants.js';

/**
 * Sync channel for secure propagation of branch updates between members.
 * Uses ECDH to establish pairwise encrypted channels.
 */
export class SyncChannel {
    /**
     * Create a sync channel between two members.
     * @param {string} groupId - Group identifier
     * @param {string} localMemberId - Local member's ID
     * @param {string} remoteMemberId - Remote member's ID
     * @param {Uint8Array} localPrivateKey - Local member's private key
     * @param {Uint8Array} remotePublicKey - Remote member's public key
     */
    constructor(groupId, localMemberId, remoteMemberId, localPrivateKey, remotePublicKey) {
        this.groupId = groupId;
        this.localMemberId = localMemberId;
        this.remoteMemberId = remoteMemberId;
        this.localPrivateKey = localPrivateKey;
        this.remotePublicKey = remotePublicKey;
        
        // Derive shared channel key using ECDH
        const sharedSecret = x25519.getSharedSecret(localPrivateKey, remotePublicKey);
        const info = new TextEncoder().encode(
            `${SYNC_CHANNEL_CONTEXT}:${groupId}:${[localMemberId, remoteMemberId].sort().join(':')}`
        );
        this.channelKey = hkdf(sha256, sharedSecret, new Uint8Array(0), info, 32);
        
        // Message counter for replay protection
        this.sendCounter = 0;
        this.receiveCounters = new Map(); // remoteMemberId -> last received counter
    }

    /**
     * Encrypt a sync message for the remote member.
     * @param {Object} message - Message payload
     * @returns {Object} Encrypted message
     */
    encryptSyncMessage(message) {
        const nonce = randomBytes(12);
        const plaintext = new TextEncoder().encode(JSON.stringify(message));
        const counter = this.sendCounter++;
        
        const associatedData = new TextEncoder().encode(
            `${this.groupId}:${this.localMemberId}:${this.remoteMemberId}:${counter}`
        );
        
        const cipher = chacha20poly1305(this.channelKey, nonce);
        const ciphertextWithTag = new Uint8Array(plaintext.length + 16);
        ciphertextWithTag.set(plaintext);
        cipher.encrypt(ciphertextWithTag.subarray(0, plaintext.length), ciphertextWithTag, associatedData);
        
        return {
            sender: this.localMemberId,
            recipient: this.remoteMemberId,
            groupId: this.groupId,
            counter,
            nonce: cryptoUtils.arrayBufferToBase64(nonce),
            ciphertext: cryptoUtils.arrayBufferToBase64(ciphertextWithTag),
            timestamp: Date.now()
        };
    }

    /**
     * Decrypt a sync message from the remote member.
     * @param {Object} encryptedMessage - Encrypted message
     * @returns {Object} Decrypted message payload
     */
    decryptSyncMessage(encryptedMessage) {
        if (encryptedMessage.sender !== this.remoteMemberId) {
            throw new Error('Message not from expected sender');
        }
        
        // Replay protection
        const lastCounter = this.receiveCounters.get(encryptedMessage.sender) || -1;
        if (encryptedMessage.counter <= lastCounter) {
            throw new Error('Replay attack detected: counter too low');
        }
        
        const nonce = new Uint8Array(cryptoUtils.base64ToArrayBuffer(encryptedMessage.nonce));
        const ciphertextWithTag = new Uint8Array(cryptoUtils.base64ToArrayBuffer(encryptedMessage.ciphertext));
        
        const associatedData = new TextEncoder().encode(
            `${encryptedMessage.groupId}:${encryptedMessage.sender}:${encryptedMessage.recipient}:${encryptedMessage.counter}`
        );
        
        const cipher = chacha20poly1305(this.channelKey, nonce);
        const plaintext = new Uint8Array(ciphertextWithTag.length - 16);
        
        cipher.decrypt(ciphertextWithTag, plaintext, associatedData);
        
        // Update received counter
        this.receiveCounters.set(encryptedMessage.sender, encryptedMessage.counter);
        
        return JSON.parse(new TextDecoder().decode(plaintext));
    }
}

/**
 * Branch propagation event for synchronizing computed branches.
 */
export class BranchPropagationEvent {
    constructor() {
        this.eventType = null;
        this.groupId = null;
        this.senderId = null;
        this.targetNodeId = null;
        this.branchPublicKey = null;      // Public component of the computed branch
        this.encryptedPrivateKey = null;  // Private component encrypted for specific recipient
        this.treeVersion = 0;
        this.timestamp = 0;
        this.signature = null;            // Ed25519 signature for authenticity
        this.affectedNodes = [];          // Node IDs that are affected by this update
    }

    /**
     * Create a branch computed event.
     * @param {string} groupId - Group ID
     * @param {string} senderId - Who computed the branch
     * @param {string} nodeId - Which node was computed
     * @param {Uint8Array} publicKey - Computed public key
     * @param {number} treeVersion - Tree version after this computation
     * @param {Array<string>} affectedNodes - IDs of affected parent nodes
     * @returns {BranchPropagationEvent}
     */
    static createBranchComputed(groupId, senderId, nodeId, publicKey, treeVersion, affectedNodes) {
        const event = new BranchPropagationEvent();
        event.eventType = SyncEventType.BRANCH_COMPUTED;
        event.groupId = groupId;
        event.senderId = senderId;
        event.targetNodeId = nodeId;
        event.branchPublicKey = bytesToHex(publicKey);
        event.treeVersion = treeVersion;
        event.timestamp = Date.now();
        event.affectedNodes = affectedNodes;
        return event;
    }

    /**
     * Create a member online event (when a member verifies their proxy and comes online).
     * @param {string} groupId - Group ID
     * @param {string} memberId - Who came online
     * @param {Uint8Array} verifiedPublicKey - Their verified leaf public key
     * @param {number} treeVersion - Current tree version
     * @returns {BranchPropagationEvent}
     */
    static createMemberOnline(groupId, memberId, verifiedPublicKey, treeVersion) {
        const event = new BranchPropagationEvent();
        event.eventType = SyncEventType.MEMBER_ONLINE;
        event.groupId = groupId;
        event.senderId = memberId;
        event.branchPublicKey = bytesToHex(verifiedPublicKey);
        event.treeVersion = treeVersion;
        event.timestamp = Date.now();
        return event;
    }

    /**
     * Serialize the event for transmission.
     * @returns {Object}
     */
    serialize() {
        return {
            eventType: this.eventType,
            groupId: this.groupId,
            senderId: this.senderId,
            targetNodeId: this.targetNodeId,
            branchPublicKey: this.branchPublicKey,
            encryptedPrivateKey: this.encryptedPrivateKey,
            treeVersion: this.treeVersion,
            timestamp: this.timestamp,
            signature: this.signature,
            affectedNodes: this.affectedNodes
        };
    }

    /**
     * Deserialize from data.
     * @param {Object} data
     * @returns {BranchPropagationEvent}
     */
    static deserialize(data) {
        const event = new BranchPropagationEvent();
        event.eventType = data.eventType;
        event.groupId = data.groupId;
        event.senderId = data.senderId;
        event.targetNodeId = data.targetNodeId;
        event.branchPublicKey = data.branchPublicKey;
        event.encryptedPrivateKey = data.encryptedPrivateKey;
        event.treeVersion = data.treeVersion;
        event.timestamp = data.timestamp;
        event.signature = data.signature;
        event.affectedNodes = data.affectedNodes || [];
        return event;
    }
}

/**
 * Manages branch synchronization state for a group.
 * Tracks pending branches, resolved branches, and propagation status.
 */
export class BranchSyncManager {
    /**
     * @param {string} groupId - Group identifier
     * @param {string} localMemberId - Local member's ID
     */
    constructor(groupId, localMemberId) {
        this.groupId = groupId;
        this.localMemberId = localMemberId;
        
        // Pending branches that need true values computed
        // nodeId -> { expectedComputer: memberId, publicKey: Uint8Array (proxy), waitingSince: timestamp }
        this.pendingBranches = new Map();
        
        // Resolved branches with true computed values
        // nodeId -> { computedBy: memberId, privateKey?: Uint8Array, publicKey: Uint8Array, computedAt: timestamp }
        this.resolvedBranches = new Map();
        
        // Sync channels to other members
        // memberId -> SyncChannel
        this.syncChannels = new Map();
        
        // Event queue for processing
        this.pendingEvents = [];
        
        // Callbacks for event handling
        this.onBranchResolved = null;
        this.onTreeUpdated = null;
    }

    /**
     * Initialize sync channels with all group members.
     * @param {Map<string, Uint8Array>} memberPublicKeys - memberId -> publicKey
     * @param {Uint8Array} localPrivateKey - Local member's private key
     */
    initializeSyncChannels(memberPublicKeys, localPrivateKey) {
        for (const [memberId, publicKey] of memberPublicKeys) {
            if (memberId !== this.localMemberId) {
                const channel = new SyncChannel(
                    this.groupId,
                    this.localMemberId,
                    memberId,
                    localPrivateKey,
                    publicKey
                );
                this.syncChannels.set(memberId, channel);
            }
        }
    }

    /**
     * Register a pending branch that needs resolution.
     * @param {string} nodeId - Node ID that has a proxy/temporary branch
     * @param {string} expectedComputer - Member ID expected to compute the true value
     * @param {Uint8Array} proxyPublicKey - Current proxy public key
     */
    registerPendingBranch(nodeId, expectedComputer, proxyPublicKey) {
        this.pendingBranches.set(nodeId, {
            expectedComputer,
            publicKey: proxyPublicKey,
            waitingSince: Date.now()
        });
    }

    /**
     * Mark a branch as resolved with true computed value.
     * @param {string} nodeId - Node ID
     * @param {string} computedBy - Who computed it
     * @param {Uint8Array} publicKey - True public key
     * @param {Uint8Array} [privateKey] - Private key (only if we computed it)
     */
    resolveBranch(nodeId, computedBy, publicKey, privateKey = null) {
        this.resolvedBranches.set(nodeId, {
            computedBy,
            publicKey,
            privateKey,
            computedAt: Date.now()
        });
        this.pendingBranches.delete(nodeId);
        
        if (this.onBranchResolved) {
            this.onBranchResolved(nodeId, computedBy, publicKey);
        }
    }

    /**
     * Create propagation messages for a newly computed branch.
     * Encrypts the branch update for each group member individually.
     * @param {string} nodeId - Node that was computed
     * @param {Uint8Array} publicKey - Computed public key
     * @param {Uint8Array} privateKey - Computed private key (to encrypt for others)
     * @param {number} treeVersion - Current tree version
     * @param {Array<string>} affectedNodes - Parent nodes affected by this computation
     * @returns {Array<Object>} Array of encrypted messages for each member
     */
    createBranchPropagationMessages(nodeId, publicKey, privateKey, treeVersion, affectedNodes) {
        const messages = [];
        
        for (const [memberId, channel] of this.syncChannels) {
            // Create the event
            const event = BranchPropagationEvent.createBranchComputed(
                this.groupId,
                this.localMemberId,
                nodeId,
                publicKey,
                treeVersion,
                affectedNodes
            );
            
            // Encrypt private key component for this specific member
            // This allows them to recompute derived nodes
            const encryptedPrivate = this._encryptPrivateKeyForMember(privateKey, memberId, channel);
            event.encryptedPrivateKey = encryptedPrivate;
            
            // Encrypt the full event using the sync channel
            const encryptedMessage = channel.encryptSyncMessage(event.serialize());
            messages.push(encryptedMessage);
        }
        
        return messages;
    }

    /**
     * Encrypt private key for a specific member using their channel key.
     * @param {Uint8Array} privateKey
     * @param {string} memberId
     * @param {SyncChannel} channel
     * @returns {string} Base64-encoded encrypted private key
     */
    _encryptPrivateKeyForMember(privateKey, memberId, channel) {
        const nonce = randomBytes(12);
        const info = new TextEncoder().encode(
            `${BRANCH_PROPAGATION_CONTEXT}:${this.groupId}:${memberId}`
        );
        
        // Derive a specific key for private key encryption
        const encKey = hkdf(sha256, channel.channelKey, new Uint8Array(0), info, 32);
        
        const cipher = chacha20poly1305(encKey, nonce);
        const ciphertextWithTag = new Uint8Array(privateKey.length + 16);
        ciphertextWithTag.set(privateKey);
        cipher.encrypt(ciphertextWithTag.subarray(0, privateKey.length), ciphertextWithTag, nonce);
        
        // Return nonce + ciphertext
        const result = new Uint8Array(12 + ciphertextWithTag.length);
        result.set(nonce);
        result.set(ciphertextWithTag, 12);
        return cryptoUtils.arrayBufferToBase64(result);
    }

    /**
     * Decrypt private key from a member's propagation message.
     * @param {string} encryptedData - Base64-encoded encrypted data
     * @param {string} senderId - Who sent the message
     * @returns {Uint8Array} Decrypted private key
     */
    _decryptPrivateKeyFromMember(encryptedData, senderId) {
        const channel = this.syncChannels.get(senderId);
        if (!channel) {
            throw new Error(`No sync channel for ${senderId}`);
        }
        
        const data = new Uint8Array(cryptoUtils.base64ToArrayBuffer(encryptedData));
        const nonce = data.slice(0, 12);
        const ciphertextWithTag = data.slice(12);
        
        const info = new TextEncoder().encode(
            `${BRANCH_PROPAGATION_CONTEXT}:${this.groupId}:${this.localMemberId}`
        );
        const encKey = hkdf(sha256, channel.channelKey, new Uint8Array(0), info, 32);
        
        const cipher = chacha20poly1305(encKey, nonce);
        const plaintext = new Uint8Array(ciphertextWithTag.length - 16);
        cipher.decrypt(ciphertextWithTag, plaintext, nonce);
        
        return plaintext;
    }

    /**
     * Process an incoming sync message.
     * @param {Object} encryptedMessage - Encrypted sync message
     * @returns {BranchPropagationEvent|null} Processed event or null if invalid
     */
    processSyncMessage(encryptedMessage) {
        const channel = this.syncChannels.get(encryptedMessage.sender);
        if (!channel) {
            console.warn(`[BranchSync] No channel for sender ${encryptedMessage.sender}`);
            return null;
        }
        
        try {
            const eventData = channel.decryptSyncMessage(encryptedMessage);
            const event = BranchPropagationEvent.deserialize(eventData);
            
            // Process based on event type
            switch (event.eventType) {
                case SyncEventType.BRANCH_COMPUTED:
                    return this._handleBranchComputed(event);
                case SyncEventType.MEMBER_ONLINE:
                    return this._handleMemberOnline(event);
                default:
                    console.warn(`[BranchSync] Unknown event type: ${event.eventType}`);
                    return event;
            }
        } catch (error) {
            console.error('[BranchSync] Error processing sync message:', error);
            return null;
        }
    }

    /**
     * Handle a branch computed event.
     * @param {BranchPropagationEvent} event
     * @returns {BranchPropagationEvent}
     */
    _handleBranchComputed(event) {
        const publicKey = hexToBytes(event.branchPublicKey);
        let privateKey = null;
        
        // Decrypt private key if included
        if (event.encryptedPrivateKey) {
            try {
                privateKey = this._decryptPrivateKeyFromMember(
                    event.encryptedPrivateKey,
                    event.senderId
                );
            } catch (error) {
                console.warn('[BranchSync] Could not decrypt private key:', error);
            }
        }
        
        // Mark branch as resolved
        this.resolveBranch(event.targetNodeId, event.senderId, publicKey, privateKey);
        
        return event;
    }

    /**
     * Handle a member online event.
     * @param {BranchPropagationEvent} event
     * @returns {BranchPropagationEvent}
     */
    _handleMemberOnline(event) {
        console.log(`[BranchSync] Member ${event.senderId} came online`);
        // The tree manager will use this to update the member's leaf status
        return event;
    }

    /**
     * Get pending branches that can be computed by the local member.
     * @returns {Array<{nodeId: string, publicKey: Uint8Array}>}
     */
    getPendingBranchesForLocal() {
        const result = [];
        for (const [nodeId, data] of this.pendingBranches) {
            if (data.expectedComputer === this.localMemberId) {
                result.push({ nodeId, publicKey: data.publicKey });
            }
        }
        return result;
    }

    /**
     * Export sync state for persistence.
     * @returns {Object}
     */
    exportState() {
        const pending = {};
        for (const [nodeId, data] of this.pendingBranches) {
            pending[nodeId] = {
                expectedComputer: data.expectedComputer,
                publicKey: bytesToHex(data.publicKey),
                waitingSince: data.waitingSince
            };
        }
        
        const resolved = {};
        for (const [nodeId, data] of this.resolvedBranches) {
            resolved[nodeId] = {
                computedBy: data.computedBy,
                publicKey: bytesToHex(data.publicKey),
                hasPrivateKey: data.privateKey !== null,
                computedAt: data.computedAt
            };
        }
        
        return { pending, resolved };
    }
}
