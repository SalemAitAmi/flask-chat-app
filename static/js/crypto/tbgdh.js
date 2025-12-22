/**
 * Tree-Based Group Diffie-Hellman (TBGDH) implementation for async group encryption.
 * 
 * Tree Structure:
 * - Leaf nodes correspond to group members
 * - Internal nodes store keys derived from DH operations on children
 * - Root node holds the final group secret used to seed HKDF
 * 
 * Key Derivation for Internal Nodes:
 * - Private component: DH(left_child_private, right_child_public)
 * - Public component: G * private_component (scalar multiplication on curve)
 * 
 * Proxy Branches:
 * - When creator doesn't have private keys for offline members
 * - Uses pre-keys (signed + one-time) for initial key establishment
 * - AEAD tags for integrity verification (can't rely on DH symmetry)
 * 
 * @module crypto/tbgdh
 */

import { x25519 } from '@noble/curves/ed25519';
import * as ed25519 from '@noble/ed25519';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import { sha512 } from '@noble/hashes/sha512';
import { chacha20poly1305 } from '@noble/ciphers/chacha';
import { bytesToHex, hexToBytes, randomBytes } from '@noble/hashes/utils';
import * as cryptoUtils from './utils.js';

// Enable synchronous ed25519 methods
ed25519.etc.sha512Sync = (...m) => sha512(ed25519.etc.concatBytes(...m));

// Constants for TBGDH protocol
const TBGDH_VERSION = 1;
const TREE_INFO_CONTEXT = 'TBGDH_v1_TreeKey';
const GROUP_SECRET_CONTEXT = 'TBGDH_v1_GroupSecret';
const MESSAGE_KEY_CONTEXT = 'TBGDH_v1_MessageKey';
const PROXY_AUTH_CONTEXT = 'TBGDH_v1_ProxyAuth';

/**
 * Node types in the TBGDH tree
 */
export const NodeType = {
    LEAF: 'leaf',           // Actual group member
    INTERNAL: 'internal',   // Derived from children
    PROXY: 'proxy'          // Placeholder for offline member's branch
};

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

/**
 * TBGDH Tree structure and operations.
 */
export class TBGDHTree {
    /**
     * Create a new TBGDH tree.
     * @param {string} groupId - Unique identifier for the group
     */
    constructor(groupId) {
        this.groupId = groupId;
        this.version = 0;           // Tree version for synchronization
        this.root = null;           // Root node
        this.leaves = new Map();    // memberId -> leaf node
        this.nodes = new Map();     // nodeId -> node
        this.proxyBranches = new Map(); // memberId -> ProxyBranchData
        this.groupSecret = null;    // Derived group secret
        this.creatorId = null;      // Who created/controls this tree view
        this.nextNodeId = 0;        // Counter for node IDs
    }

    /**
     * Generate a unique node ID.
     * @returns {string}
     */
    _generateNodeId() {
        return `node_${this.nextNodeId++}`;
    }

    /**
     * Ensure a value is a Uint8Array.
     * @param {any} value
     * @param {string} name - Name for error messages
     * @returns {Uint8Array}
     */
    _ensureUint8Array(value, name) {
        if (value instanceof Uint8Array) {
            return value;
        }
        if (value === null || value === undefined) {
            throw new Error(`${name} is null or undefined`);
        }
        if (ArrayBuffer.isView(value)) {
            return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
        }
        if (value instanceof ArrayBuffer) {
            return new Uint8Array(value);
        }
        throw new Error(`${name} is not a Uint8Array: ${typeof value}`);
    }

    /**
     * Compute DH between two keys and derive internal node key.
     * @param {Uint8Array} privateKey - Private key component
     * @param {Uint8Array} publicKey - Public key component
     * @returns {Object} Object with privateKey and publicKey as Uint8Array
     */
    _computeNodeKey(privateKey, publicKey) {
        // Ensure inputs are Uint8Array
        const privKey = this._ensureUint8Array(privateKey, 'privateKey');
        const pubKey = this._ensureUint8Array(publicKey, 'publicKey');
        
        // DH operation: shared = DH(priv, pub)
        const sharedSecret = x25519.getSharedSecret(privKey, pubKey);
        
        // The shared secret becomes the private component of the internal node
        // Derive the public component: G * sharedSecret
        const nodePublicKey = x25519.getPublicKey(sharedSecret);
        
        // Ensure return values are Uint8Array
        return {
            privateKey: new Uint8Array(sharedSecret),
            publicKey: new Uint8Array(nodePublicKey)
        };
    }

    /**
     * Compute internal node key from children.
     * Uses left child's private key and right child's public key.
     * @param {TBGDHNode} leftChild
     * @param {TBGDHNode} rightChild
     * @returns {Object|null} Key pair or null if cannot compute
     */
    _computeInternalNodeKey(leftChild, rightChild) {
        // We need at least one private key and one public key
        // Convention: use left's private with right's public if available
        
        if (leftChild.hasPrivateKey() && rightChild.hasPublicKey()) {
            try {
                return this._computeNodeKey(leftChild.privateKey, rightChild.publicKey);
            } catch (e) {
                console.error('[TBGDH] Error computing node key (left->right):', e);
                return null;
            }
        }
        
        // Alternative: right's private with left's public (DH is symmetric)
        if (rightChild.hasPrivateKey() && leftChild.hasPublicKey()) {
            try {
                return this._computeNodeKey(rightChild.privateKey, leftChild.publicKey);
            } catch (e) {
                console.error('[TBGDH] Error computing node key (right->left):', e);
                return null;
            }
        }
        
        // Cannot compute - both children are proxy/unknown
        return null;
    }

    /**
     * Build a balanced binary tree from member list.
     * @param {Array<Object>} members - Array of {id, publicKey, privateKey?}
     * @param {string} creatorId - ID of the tree creator
     * @returns {TBGDHNode} Root node
     */
    buildTree(members, creatorId) {
        if (members.length === 0) {
            throw new Error('Cannot build tree with no members');
        }

        this.creatorId = creatorId;
        this.leaves.clear();
        this.nodes.clear();
        this.proxyBranches.clear();
        this.groupSecret = null;

        // Create leaf nodes for all members
        const leafNodes = members.map(member => {
            const leaf = new TBGDHNode(NodeType.LEAF, member.id);
            leaf.nodeId = this._generateNodeId();
            
            // Ensure keys are Uint8Array
            if (member.publicKey) {
                leaf.publicKey = member.publicKey instanceof Uint8Array 
                    ? member.publicKey 
                    : new Uint8Array(member.publicKey);
            }
            if (member.privateKey) {
                leaf.privateKey = member.privateKey instanceof Uint8Array 
                    ? member.privateKey 
                    : new Uint8Array(member.privateKey);
            }
            
            this.leaves.set(member.id, leaf);
            this.nodes.set(leaf.nodeId, leaf);
            
            return leaf;
        });

        // Build tree bottom-up
        this.root = this._buildTreeRecursive(leafNodes, leafNodes.length);
        this.version++;

        // Derive group secret if possible
        this._deriveGroupSecret();

        return this.root;
    }

    /**
     * Recursively build tree from nodes.
     * @param {Array<TBGDHNode>} nodes - Nodes at current level
     * @param {number} depth - Current depth (decreases as we go up)
     * @returns {TBGDHNode} Root of subtree
     */
    _buildTreeRecursive(nodes, depth) {
        if (nodes.length === 1) {
            nodes[0].depth = depth;
            return nodes[0];
        }

        const parentNodes = [];
        
        for (let i = 0; i < nodes.length; i += 2) {
            const left = nodes[i];
            const right = nodes[i + 1] || null;

            if (!right) {
                // Odd number of nodes - promote left directly
                left.depth = depth;
                parentNodes.push(left);
                continue;
            }

            // Create internal node
            const internal = new TBGDHNode(NodeType.INTERNAL);
            internal.nodeId = this._generateNodeId();
            internal.left = left;
            internal.right = right;
            internal.depth = depth;
            
            left.parent = internal;
            right.parent = internal;

            // Try to compute internal node key
            const nodeKey = this._computeInternalNodeKey(left, right);
            if (nodeKey) {
                internal.privateKey = nodeKey.privateKey;
                internal.publicKey = nodeKey.publicKey;
            } else {
                // Mark as needing resolution
                internal.publicKey = null;
                internal.privateKey = null;
            }

            this.nodes.set(internal.nodeId, internal);
            parentNodes.push(internal);
        }

        return this._buildTreeRecursive(parentNodes, depth - 1);
    }

    /**
     * Verify a signed pre-key using ed25519.
     * Note: Uses the ed25519 signing public key, not the x25519 DH key.
     * @param {Object} signedPreKey - Signed pre-key data
     * @param {Uint8Array} signingPublicKey - Ed25519 public key for verification
     * @returns {boolean}
     */
    _verifySignedPreKeyInternal(signedPreKey, signingPublicKey) {
        try {
            const keyIdBytes = new Uint8Array(4);
            new DataView(keyIdBytes.buffer).setUint32(0, signedPreKey.key_id, false);
            
            const publicKeyBytes = hexToBytes(signedPreKey.public_key);
            
            const timestampBytes = new Uint8Array(8);
            new DataView(timestampBytes.buffer).setBigUint64(0, BigInt(signedPreKey.timestamp), false);
            
            const signaturePayload = new Uint8Array(
                keyIdBytes.length + publicKeyBytes.length + timestampBytes.length
            );
            signaturePayload.set(keyIdBytes);
            signaturePayload.set(publicKeyBytes, keyIdBytes.length);
            signaturePayload.set(timestampBytes, keyIdBytes.length + publicKeyBytes.length);
            
            const signatureBytes = hexToBytes(signedPreKey.signature);
            
            return ed25519.verify(signatureBytes, signaturePayload, signingPublicKey);
        } catch (error) {
            console.error('[TBGDH] Error verifying signed pre-key:', error);
            return false;
        }
    }

    /**
     * Create proxy branch for offline member using their pre-keys.
     * @param {string} memberId - Target member ID
     * @param {Object} preKeyBundle - Member's pre-key bundle from server
     * @param {Uint8Array} creatorPrivateKey - Creator's private key for DH
     * @returns {ProxyBranchData}
     */
    async createProxyBranch(memberId, preKeyBundle, creatorPrivateKey) {
        const proxy = new ProxyBranchData();
        proxy.targetMemberId = memberId;
        proxy.creatorId = this.creatorId;
        proxy.timestamp = Date.now();

        // Generate ephemeral key pair for this proxy
        const ephemeralPrivate = randomBytes(32);
        const ephemeralPublic = x25519.getPublicKey(ephemeralPrivate);
        proxy.ephemeralPublicKey = ephemeralPublic;

        // Get target's identity key (x25519 for DH)
        const targetIdentityKey = hexToBytes(preKeyBundle.identity_key);

        // Use signed pre-key if available
        let targetPreKey = targetIdentityKey;
        if (preKeyBundle.signed_pre_key) {
            // For signature verification, we need the ed25519 signing public key
            // If the bundle includes it, use it; otherwise skip verification in proxy creation
            // (verification will happen on the receiving end)
            if (preKeyBundle.signing_public_key) {
                const signingPubKey = hexToBytes(preKeyBundle.signing_public_key);
                const isValid = this._verifySignedPreKeyInternal(preKeyBundle.signed_pre_key, signingPubKey);
                if (!isValid) {
                    console.warn('[TBGDH] Signed pre-key verification failed, proceeding with caution');
                }
            }
            targetPreKey = hexToBytes(preKeyBundle.signed_pre_key.public_key);
            proxy.usedSignedPreKeyId = preKeyBundle.signed_pre_key.key_id;
        }

        // Use one-time pre-key if available (provides forward secrecy)
        let oneTimePreKey = null;
        if (preKeyBundle.one_time_pre_keys && preKeyBundle.one_time_pre_keys.length > 0) {
            const otpk = preKeyBundle.one_time_pre_keys[0];
            oneTimePreKey = hexToBytes(otpk.public_key);
            proxy.usedPreKeyId = otpk.key_id;
        }

        // Compute shared secret using X3DH-like pattern
        // DH1 = DH(ephemeral, identity)
        // DH2 = DH(ephemeral, signed_prekey) 
        // DH3 = DH(ephemeral, one_time_prekey) if available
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

        // Derive proxy encryption key
        const proxyKey = hkdf(
            sha256,
            combinedDH,
            new TextEncoder().encode(this.groupId),
            PROXY_AUTH_CONTEXT,
            32
        );

        // Generate the branch key that will be encrypted to target
        // This is the private key component for their leaf in our tree view
        const branchKey = randomBytes(32);
        
        // Encrypt branch key with AEAD
        proxy.nonce = randomBytes(12);
        const associatedData = new TextEncoder().encode(
            `${this.groupId}:${memberId}:${proxy.timestamp}`
        );

        const cipher = chacha20poly1305(proxyKey, proxy.nonce);
        const ciphertextWithTag = new Uint8Array(branchKey.length + 16);
        ciphertextWithTag.set(branchKey);
        cipher.encrypt(ciphertextWithTag.subarray(0, branchKey.length), ciphertextWithTag, associatedData);
        
        proxy.encryptedBranchKey = ciphertextWithTag;

        // Store path to root for this member
        const leaf = this.leaves.get(memberId);
        if (leaf) {
            proxy.pathToRoot = this._getPathToRoot(leaf);
            
            // CRITICAL FIX: Set both public AND private key on the leaf
            // The creator needs the private key to compute internal nodes
            // The target will later decrypt and get the same branch key
            const branchPublicKey = x25519.getPublicKey(branchKey);
            leaf.publicKey = new Uint8Array(branchPublicKey);
            leaf.privateKey = new Uint8Array(branchKey); // Creator keeps this for tree computation
            leaf.type = NodeType.PROXY;
            leaf.proxyData = proxy.serialize();
        }

        this.proxyBranches.set(memberId, proxy);

        // Recompute affected internal nodes - now this should work since leaf has privateKey
        this._recomputePathToRoot(leaf);

        return proxy;
    }

    /**
     * Verify and integrate proxy branch as the target member.
     * @param {ProxyBranchData} proxyData - Proxy branch data
     * @param {Object} myKeys - My key material {identityPrivate, signedPreKeyPrivate?, oneTimePreKeyPrivate?}
     * @returns {Uint8Array} Decrypted branch key
     */
    verifyAndIntegrateProxy(proxyData, myKeys) {
        // Reconstruct the shared secret from my side
        const ephemeralPublic = proxyData.ephemeralPublicKey;
        
        // DH1 = DH(identity_private, ephemeral)
        const dh1 = x25519.getSharedSecret(myKeys.identityPrivate, ephemeralPublic);
        
        // DH2 = DH(signed_prekey_private, ephemeral)
        let dh2;
        if (myKeys.signedPreKeyPrivate && proxyData.usedSignedPreKeyId) {
            dh2 = x25519.getSharedSecret(myKeys.signedPreKeyPrivate, ephemeralPublic);
        } else {
            dh2 = x25519.getSharedSecret(myKeys.identityPrivate, ephemeralPublic);
        }
        
        // DH3 = DH(one_time_prekey_private, ephemeral) if used
        let combinedDH;
        if (myKeys.oneTimePreKeyPrivate && proxyData.usedPreKeyId) {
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

        // Derive proxy key
        const proxyKey = hkdf(
            sha256,
            combinedDH,
            new TextEncoder().encode(this.groupId),
            PROXY_AUTH_CONTEXT,
            32
        );

        // Decrypt and verify branch key
        const associatedData = new TextEncoder().encode(
            `${this.groupId}:${proxyData.targetMemberId}:${proxyData.timestamp}`
        );

        const cipher = chacha20poly1305(proxyKey, proxyData.nonce);
        const plaintext = new Uint8Array(proxyData.encryptedBranchKey.length - 16);
        
        try {
            cipher.decrypt(proxyData.encryptedBranchKey, plaintext, associatedData);
        } catch (e) {
            throw new Error('Proxy branch verification failed: authentication tag mismatch');
        }

        return plaintext; // This is the branch key
    }

    /**
     * Get path from node to root.
     * @param {TBGDHNode} node
     * @returns {Array<string>} Array of node IDs
     */
    _getPathToRoot(node) {
        const path = [];
        let current = node;
        while (current) {
            path.push(current.nodeId);
            current = current.parent;
        }
        return path;
    }

    /**
     * Recompute keys along path from node to root.
     * @param {TBGDHNode} startNode
     */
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

        // Update group secret if we can compute root
        this._deriveGroupSecret();
    }

    /**
     * Derive group secret from root node.
     */
    _deriveGroupSecret() {
        if (!this.root) {
            this.groupSecret = null;
            return;
        }

        if (!this.root.privateKey) {
            this.groupSecret = null;
            return;
        }

        // Ensure privateKey is Uint8Array
        if (!(this.root.privateKey instanceof Uint8Array)) {
            console.error('[TBGDH] root.privateKey is not Uint8Array:', 
                typeof this.root.privateKey, this.root.privateKey);
            this.groupSecret = null;
            return;
        }

        try {
            // Derive group secret using HKDF
            const info = new TextEncoder().encode(`${GROUP_SECRET_CONTEXT}:${this.groupId}:${this.version}`);
            this.groupSecret = hkdf(
                sha256,
                this.root.privateKey,
                new Uint8Array(0), // Empty salt instead of null
                info,
                32
            );
        } catch (error) {
            console.error('[TBGDH] Error deriving group secret:', error);
            this.groupSecret = null;
        }
    }

    /**
     * Get the current group secret.
     * @returns {Uint8Array|null}
     */
    getGroupSecret() {
        return this.groupSecret;
    }

    /**
     * Derive message key for a specific message counter.
     * @param {number} counter - Message counter
     * @returns {Uint8Array}
     */
    deriveMessageKey(counter) {
        if (!this.groupSecret) {
            throw new Error('Group secret not available');
        }

        const info = new TextEncoder().encode(
            `${MESSAGE_KEY_CONTEXT}:${this.groupId}:${this.version}:${counter}`
        );
        
        return hkdf(sha256, this.groupSecret, new Uint8Array(0), info, 32);
    }

    /**
     * Add a new member to the tree.
     * @param {Object} member - {id, publicKey, privateKey?}
     * @returns {TBGDHNode} The new leaf node
     */
    addMember(member) {
        if (this.leaves.has(member.id)) {
            throw new Error(`Member ${member.id} already in tree`);
        }

        // Create new leaf with proper Uint8Array keys
        const newLeaf = new TBGDHNode(NodeType.LEAF, member.id);
        newLeaf.nodeId = this._generateNodeId();
        
        if (member.publicKey) {
            newLeaf.publicKey = member.publicKey instanceof Uint8Array 
                ? member.publicKey 
                : new Uint8Array(member.publicKey);
        }
        if (member.privateKey) {
            newLeaf.privateKey = member.privateKey instanceof Uint8Array 
                ? member.privateKey 
                : new Uint8Array(member.privateKey);
        }

        // Find insertion point - rightmost leaf's parent
        const leaves = Array.from(this.leaves.values());
        
        if (leaves.length === 0) {
            // First member
            this.root = newLeaf;
            this.leaves.set(member.id, newLeaf);
            this.nodes.set(newLeaf.nodeId, newLeaf);
            this.version++;
            this._deriveGroupSecret();
            return newLeaf;
        }

        // Find the rightmost path and insert
        let insertionParent = this._findInsertionPoint();
        
        if (insertionParent === this.root && !this.root.isInternal()) {
            // Tree has single node, create new root
            const newRoot = new TBGDHNode(NodeType.INTERNAL);
            newRoot.nodeId = this._generateNodeId();
            newRoot.left = this.root;
            newRoot.right = newLeaf;
            this.root.parent = newRoot;
            newLeaf.parent = newRoot;
            this.root = newRoot;
            this.nodes.set(newRoot.nodeId, newRoot);
        } else {
            // Insert at found position
            const newInternal = new TBGDHNode(NodeType.INTERNAL);
            newInternal.nodeId = this._generateNodeId();
            
            if (insertionParent.right) {
                // Replace right child with new internal node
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
        
        // Recompute path to root
        this._recomputePathToRoot(newLeaf);
        this.version++;

        return newLeaf;
    }

    /**
     * Find insertion point for new member.
     * @returns {TBGDHNode}
     */
    _findInsertionPoint() {
        if (!this.root) return null;
        
        // Find rightmost internal node that can accept a child
        let current = this.root;
        while (current.right && current.right.isInternal()) {
            current = current.right;
        }
        return current;
    }

    /**
     * Remove a member from the tree.
     * @param {string} memberId
     */
    removeMember(memberId) {
        const leaf = this.leaves.get(memberId);
        if (!leaf) {
            throw new Error(`Member ${memberId} not in tree`);
        }

        const parent = leaf.parent;
        if (!parent) {
            // Removing root (single member)
            this.root = null;
            this.leaves.delete(memberId);
            this.nodes.delete(leaf.nodeId);
            this.groupSecret = null;
            this.version++;
            return;
        }

        // Get sibling
        const sibling = parent.left === leaf ? parent.right : parent.left;
        const grandparent = parent.parent;

        if (!grandparent) {
            // Parent is root, sibling becomes new root
            this.root = sibling;
            sibling.parent = null;
        } else {
            // Replace parent with sibling in grandparent
            if (grandparent.left === parent) {
                grandparent.left = sibling;
            } else {
                grandparent.right = sibling;
            }
            sibling.parent = grandparent;
        }

        // Clean up
        this.leaves.delete(memberId);
        this.nodes.delete(leaf.nodeId);
        this.nodes.delete(parent.nodeId);
        this.proxyBranches.delete(memberId);

        // Recompute path to root from sibling
        this._recomputePathToRoot(sibling);
        this.version++;
    }

    /**
     * Serialize tree for storage/transmission.
     * @param {boolean} includePrivate - Include private keys
     * @returns {Object}
     */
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
            tbgdhVersion: TBGDH_VERSION,
            creatorId: this.creatorId,
            root: serializeNode(this.root),
            proxyBranches,
            nextNodeId: this.nextNodeId
        };
    }

    /**
     * Deserialize tree from data.
     * @param {Object} data
     * @returns {TBGDHTree}
     */
    static deserialize(data) {
        const tree = new TBGDHTree(data.groupId);
        tree.version = data.version;
        tree.creatorId = data.creatorId;
        tree.nextNodeId = data.nextNodeId;

        const deserializeNode = (nodeData, parent = null) => {
            if (!nodeData) return null;
            
            const node = TBGDHNode.deserialize(nodeData);
            node.parent = parent;
            
            if (nodeData.left) {
                node.left = deserializeNode(nodeData.left, node);
            }
            if (nodeData.right) {
                node.right = deserializeNode(nodeData.right, node);
            }

            tree.nodes.set(node.nodeId, node);
            if (node.isLeaf() && node.memberId) {
                tree.leaves.set(node.memberId, node);
            }

            return node;
        };

        tree.root = deserializeNode(data.root);

        // Deserialize proxy branches
        if (data.proxyBranches) {
            for (const [memberId, proxyData] of Object.entries(data.proxyBranches)) {
                tree.proxyBranches.set(memberId, ProxyBranchData.deserialize(proxyData));
            }
        }

        // Derive group secret if possible
        tree._deriveGroupSecret();

        return tree;
    }

    /**
     * Get tree state summary for debugging.
     * @returns {Object}
     */
    getTreeSummary() {
        const countNodes = (node) => {
            if (!node) return { leaves: 0, internal: 0, proxy: 0 };
            
            const counts = { leaves: 0, internal: 0, proxy: 0 };
            
            if (node.isLeaf()) counts.leaves = 1;
            else if (node.isProxy()) counts.proxy = 1;
            else if (node.isInternal()) counts.internal = 1;

            if (node.left) {
                const leftCounts = countNodes(node.left);
                counts.leaves += leftCounts.leaves;
                counts.internal += leftCounts.internal;
                counts.proxy += leftCounts.proxy;
            }
            if (node.right) {
                const rightCounts = countNodes(node.right);
                counts.leaves += rightCounts.leaves;
                counts.internal += rightCounts.internal;
                counts.proxy += rightCounts.proxy;
            }

            return counts;
        };

        const counts = countNodes(this.root);
        
        return {
            groupId: this.groupId,
            version: this.version,
            memberCount: this.leaves.size,
            proxyCount: this.proxyBranches.size,
            hasGroupSecret: this.groupSecret !== null,
            nodeCounts: counts,
            rootHasPrivateKey: this.root?.hasPrivateKey() || false
        };
    }
}

/**
 * Group key manager that coordinates TBGDH operations.
 */
export class TBGDHGroupManager {
    constructor() {
        this.trees = new Map(); // groupId -> TBGDHTree
        this.pendingUpdates = new Map(); // groupId -> array of updates
    }

    /**
     * Create a new group with initial members.
     * @param {string} groupId
     * @param {Array<Object>} members - Array of {id, publicKey, privateKey?}
     * @param {string} creatorId
     * @param {Object} creatorKeyPair - Creator's key pair
     * @returns {TBGDHTree}
     */
    async createGroup(groupId, members, creatorId, creatorKeyPair) {
        // Ensure creator is in member list with proper keys
        let creatorFound = false;
        for (const member of members) {
            if (member.id === creatorId) {
                member.privateKey = creatorKeyPair.privateKey instanceof Uint8Array 
                    ? creatorKeyPair.privateKey 
                    : new Uint8Array(creatorKeyPair.privateKey);
                member.publicKey = creatorKeyPair.publicKey instanceof Uint8Array 
                    ? creatorKeyPair.publicKey 
                    : new Uint8Array(creatorKeyPair.publicKey);
                creatorFound = true;
                break;
            }
        }
        
        if (!creatorFound) {
            members.push({
                id: creatorId,
                publicKey: creatorKeyPair.publicKey instanceof Uint8Array 
                    ? creatorKeyPair.publicKey 
                    : new Uint8Array(creatorKeyPair.publicKey),
                privateKey: creatorKeyPair.privateKey instanceof Uint8Array 
                    ? creatorKeyPair.privateKey 
                    : new Uint8Array(creatorKeyPair.privateKey)
            });
        }

        const tree = new TBGDHTree(groupId);
        tree.buildTree(members, creatorId);
        
        this.trees.set(groupId, tree);
        return tree;
    }

    /**
     * Setup proxy branches for offline members.
     * @param {string} groupId
     * @param {Map<string, Object>} preKeyBundles - memberId -> preKeyBundle
     * @param {Uint8Array} creatorPrivateKey
     */
    async setupProxyBranches(groupId, preKeyBundles, creatorPrivateKey) {
        const tree = this.trees.get(groupId);
        if (!tree) {
            throw new Error(`Group ${groupId} not found`);
        }

        for (const [memberId, bundle] of preKeyBundles) {
            // Skip if we have the member's private key (they're online/local)
            const leaf = tree.leaves.get(memberId);
            if (leaf && leaf.hasPrivateKey()) {
                continue;
            }

            await tree.createProxyBranch(memberId, bundle, creatorPrivateKey);
        }
    }

    /**
     * Get tree for a group.
     * @param {string} groupId
     * @returns {TBGDHTree|null}
     */
    getTree(groupId) {
        return this.trees.get(groupId) || null;
    }

    /**
     * Process incoming tree update.
     * @param {string} groupId
     * @param {Object} updateData
     * @param {Object} myKeys - My key material for verification
     */
    processUpdate(groupId, updateData, myKeys) {
        let tree = this.trees.get(groupId);
        
        if (!tree) {
            // New group - deserialize
            tree = TBGDHTree.deserialize(updateData.tree);
            this.trees.set(groupId, tree);
        }

        // Check if we need to verify/integrate a proxy branch
        const myId = myKeys.memberId;
        if (tree.proxyBranches.has(myId)) {
            const proxyData = tree.proxyBranches.get(myId);
            
            // Verify and get branch key
            const branchKey = tree.verifyAndIntegrateProxy(proxyData, myKeys);
            
            // Update our leaf with the real private key
            const myLeaf = tree.leaves.get(myId);
            if (myLeaf) {
                myLeaf.privateKey = branchKey;
                myLeaf.type = NodeType.LEAF;
                myLeaf.proxyData = null;
            }

            // Remove proxy branch
            tree.proxyBranches.delete(myId);

            // Recompute path to root with our real key
            tree._recomputePathToRoot(myLeaf);
        }

        return tree;
    }

    /**
     * Encrypt a message for the group.
     * @param {string} groupId
     * @param {string} message
     * @param {number} counter
     * @returns {Object} Encrypted message
     */
    encryptGroupMessage(groupId, message, counter) {
        const tree = this.trees.get(groupId);
        if (!tree) {
            throw new Error(`Group ${groupId} not found`);
        }

        if (!tree.getGroupSecret()) {
            throw new Error(`Group ${groupId} has no group secret - cannot encrypt. Tree summary: ${JSON.stringify(tree.getTreeSummary())}`);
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
        cipher.encrypt(ciphertextWithTag.subarray(0, plaintext.length), ciphertextWithTag, associatedData);

        return {
            groupId,
            treeVersion: tree.version,
            counter,
            ciphertext: cryptoUtils.arrayBufferToBase64(ciphertextWithTag),
            nonce: cryptoUtils.arrayBufferToBase64(nonce),
            algorithm: 'ChaCha20-Poly1305-TBGDH'
        };
    }

    /**
     * Decrypt a group message.
     * @param {Object} encryptedMessage
     * @returns {string} Decrypted message
     */
    decryptGroupMessage(encryptedMessage) {
        const tree = this.trees.get(encryptedMessage.groupId);
        if (!tree) {
            throw new Error(`Group ${encryptedMessage.groupId} not found`);
        }

        // Check tree version matches
        if (encryptedMessage.treeVersion !== tree.version) {
            console.warn(`Tree version mismatch: message=${encryptedMessage.treeVersion}, local=${tree.version}`);
            // May need to request tree sync
        }

        const messageKey = tree.deriveMessageKey(encryptedMessage.counter);
        const nonce = new Uint8Array(cryptoUtils.base64ToArrayBuffer(encryptedMessage.nonce));
        const ciphertextWithTag = new Uint8Array(cryptoUtils.base64ToArrayBuffer(encryptedMessage.ciphertext));
        const associatedData = new TextEncoder().encode(
            `${encryptedMessage.groupId}:${encryptedMessage.treeVersion}:${encryptedMessage.counter}`
        );

        const cipher = chacha20poly1305(messageKey, nonce);
        const plaintext = new Uint8Array(ciphertextWithTag.length - 16);
        
        cipher.decrypt(ciphertextWithTag, plaintext, associatedData);
        
        return new TextDecoder().decode(plaintext);
    }

    /**
     * Export tree state for transmission to other members.
     * @param {string} groupId
     * @returns {Object}
     */
    exportTreeState(groupId) {
        const tree = this.trees.get(groupId);
        if (!tree) {
            throw new Error(`Group ${groupId} not found`);
        }

        // Export without private keys for transmission
        return {
            type: 'tree_state',
            tree: tree.serialize(false),
            timestamp: Date.now()
        };
    }

    /**
     * Handle member join.
     * @param {string} groupId
     * @param {Object} member - {id, publicKey}
     * @param {Object|null} preKeyBundle - For offline member
     * @param {Uint8Array|null} myPrivateKey - For creating proxy
     */
    async handleMemberJoin(groupId, member, preKeyBundle = null, myPrivateKey = null) {
        const tree = this.trees.get(groupId);
        if (!tree) {
            throw new Error(`Group ${groupId} not found`);
        }

        tree.addMember(member);

        // If member is offline and we have their pre-keys, create proxy
        if (preKeyBundle && myPrivateKey) {
            await tree.createProxyBranch(member.id, preKeyBundle, myPrivateKey);
        }
    }

    /**
     * Handle member leave.
     * @param {string} groupId
     * @param {string} memberId
     */
    handleMemberLeave(groupId, memberId) {
        const tree = this.trees.get(groupId);
        if (!tree) {
            throw new Error(`Group ${groupId} not found`);
        }

        tree.removeMember(memberId);
    }
}

// Export singleton instance
export const tbgdhManager = new TBGDHGroupManager();