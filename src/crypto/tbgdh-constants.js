/**
 * TBGDH Protocol constants and type definitions.
 * @module crypto/tbgdh-constants
 */

// Protocol version
export const TBGDH_VERSION = 1;

// HKDF context strings for domain separation
export const TREE_INFO_CONTEXT = 'TBGDH_v1_TreeKey';
export const GROUP_SECRET_CONTEXT = 'TBGDH_v1_GroupSecret';
export const MESSAGE_KEY_CONTEXT = 'TBGDH_v1_MessageKey';
export const PROXY_AUTH_CONTEXT = 'TBGDH_v1_ProxyAuth';
export const SYNC_CHANNEL_CONTEXT = 'TBGDH_v1_SyncChannel';
export const BRANCH_PROPAGATION_CONTEXT = 'TBGDH_v1_BranchPropagation';

/**
 * Sync event types for branch propagation protocol
 */
export const SyncEventType = {
    BRANCH_COMPUTED: 'branch_computed',      // A member computed a true branch value
    BRANCH_REQUEST: 'branch_request',        // Request for branch computation
    TREE_UPDATE: 'tree_update',              // Full tree state update
    KEY_ROTATION: 'key_rotation',            // Member rotated their key
    MEMBER_ONLINE: 'member_online'           // Member came online and verified proxy
};

/**
 * Node types in the TBGDH tree
 */
export const NodeType = {
    LEAF: 'leaf',           // Actual group member
    INTERNAL: 'internal',   // Derived from children
    PROXY: 'proxy'          // Placeholder for offline member's branch
};
