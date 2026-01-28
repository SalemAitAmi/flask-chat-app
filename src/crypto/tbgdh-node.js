/**
 * TBGDH Node classes for tree structure.
 * @module crypto/tbgdh-node
 */

import { bytesToHex, hexToBytes } from '@noble/hashes/utils';
import { NodeType } from './tbgdh-constants.js';
import * as cryptoUtils from './utils.js';

/**
 * Represents a node in the TBGDH tree.
 */
export class TBGDHNode {
    /**
     * Create a new TBGDH node.
     * @param {string} type - Node type (leaf, internal, proxy)
     * @param {string|null} memberId - Member identifier for leaf nodes
     */
    constructor(type, memberId = null) {
        this.type = type;
        this.memberId = memberId;
        this.publicKey = null;      // Public component (always available)
        this.privateKey = null;     // Private component (only if we can compute it)
        this.left = null;           // Left child
        this.right = null;          // Right child
        this.parent = null;         // Parent node
        this.nodeId = null;         // Unique identifier in tree
        this.depth = 0;             // Depth in tree (root = 0)
        
        // For proxy nodes - authentication data
        this.proxyData = null;
    }

    /**
     * Check if this node has computable private key.
     * @returns {boolean}
     */
    hasPrivateKey() {
        return this.privateKey !== null && this.privateKey instanceof Uint8Array;
    }

    /**
     * Check if this node has a valid public key.
     * @returns {boolean}
     */
    hasPublicKey() {
        return this.publicKey !== null && this.publicKey instanceof Uint8Array;
    }

    /**
     * Check if this is a leaf node.
     * @returns {boolean}
     */
    isLeaf() {
        return this.type === NodeType.LEAF;
    }

    /**
     * Check if this is an internal node.
     * @returns {boolean}
     */
    isInternal() {
        return this.type === NodeType.INTERNAL;
    }

    /**
     * Check if this is a proxy node.
     * @returns {boolean}
     */
    isProxy() {
        return this.type === NodeType.PROXY;
    }

    /**
     * Serialize node for transmission/storage.
     * @param {boolean} includePrivate - Include private key (only for local storage)
     * @returns {Object}
     */
    serialize(includePrivate = false) {
        const data = {
            type: this.type,
            memberId: this.memberId,
            nodeId: this.nodeId,
            depth: this.depth,
            publicKey: this.publicKey instanceof Uint8Array ? bytesToHex(this.publicKey) : null
        };

        if (includePrivate && this.privateKey instanceof Uint8Array) {
            data.privateKey = bytesToHex(this.privateKey);
        }

        if (this.proxyData) {
            data.proxyData = this.proxyData;
        }

        return data;
    }

    /**
     * Deserialize node from data.
     * @param {Object} data - Serialized node data
     * @returns {TBGDHNode}
     */
    static deserialize(data) {
        const node = new TBGDHNode(data.type, data.memberId);
        node.nodeId = data.nodeId;
        node.depth = data.depth;
        
        if (data.publicKey) {
            node.publicKey = hexToBytes(data.publicKey);
        }
        if (data.privateKey) {
            node.privateKey = hexToBytes(data.privateKey);
        }
        if (data.proxyData) {
            node.proxyData = data.proxyData;
        }

        return node;
    }
}

/**
 * Proxy branch data for offline members.
 * Contains all information needed for the offline member to verify and integrate.
 */
export class ProxyBranchData {
    constructor() {
        this.targetMemberId = null;     // Who this proxy is for
        this.ephemeralPublicKey = null; // Ephemeral key used for proxy DH
        this.usedPreKeyId = null;       // Which one-time pre-key was used (if any)
        this.usedSignedPreKeyId = null; // Which signed pre-key was used
        this.encryptedBranchKey = null; // Branch key encrypted to target
        this.authTag = null;            // AEAD authentication tag
        this.nonce = null;              // Nonce for AEAD
        this.creatorId = null;          // Who created this proxy
        this.timestamp = null;          // When proxy was created
        this.pathToRoot = [];           // Node IDs from this leaf to root
    }

    /**
     * Serialize proxy data for transmission.
     * @returns {Object}
     */
    serialize() {
        return {
            targetMemberId: this.targetMemberId,
            ephemeralPublicKey: this.ephemeralPublicKey ? bytesToHex(this.ephemeralPublicKey) : null,
            usedPreKeyId: this.usedPreKeyId,
            usedSignedPreKeyId: this.usedSignedPreKeyId,
            encryptedBranchKey: this.encryptedBranchKey ? cryptoUtils.arrayBufferToBase64(this.encryptedBranchKey) : null,
            authTag: this.authTag ? cryptoUtils.arrayBufferToBase64(this.authTag) : null,
            nonce: this.nonce ? cryptoUtils.arrayBufferToBase64(this.nonce) : null,
            creatorId: this.creatorId,
            timestamp: this.timestamp,
            pathToRoot: this.pathToRoot
        };
    }

    /**
     * Deserialize proxy data.
     * @param {Object} data
     * @returns {ProxyBranchData}
     */
    static deserialize(data) {
        const proxy = new ProxyBranchData();
        proxy.targetMemberId = data.targetMemberId;
        proxy.ephemeralPublicKey = data.ephemeralPublicKey ? hexToBytes(data.ephemeralPublicKey) : null;
        proxy.usedPreKeyId = data.usedPreKeyId;
        proxy.usedSignedPreKeyId = data.usedSignedPreKeyId;
        proxy.encryptedBranchKey = data.encryptedBranchKey ? 
            new Uint8Array(cryptoUtils.base64ToArrayBuffer(data.encryptedBranchKey)) : null;
        proxy.authTag = data.authTag ? 
            new Uint8Array(cryptoUtils.base64ToArrayBuffer(data.authTag)) : null;
        proxy.nonce = data.nonce ? 
            new Uint8Array(cryptoUtils.base64ToArrayBuffer(data.nonce)) : null;
        proxy.creatorId = data.creatorId;
        proxy.timestamp = data.timestamp;
        proxy.pathToRoot = data.pathToRoot;
        return proxy;
    }
}
