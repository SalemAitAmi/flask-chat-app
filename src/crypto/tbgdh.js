/**
 * Tree-Based Group Diffie-Hellman (TBGDH) implementation for async group encryption.
 * 
 * This module re-exports all TBGDH components from their respective sub-modules:
 * - tbgdh-constants: Protocol constants and type definitions
 * - tbgdh-node: Node classes for tree structure
 * - tbgdh-sync: Synchronization protocol for branch propagation
 * - tbgdh-tree: Tree structure and operations
 * - tbgdh-manager: Group key manager
 * 
 * @module crypto/tbgdh
 */

// Re-export constants
export { 
    NodeType, 
    SyncEventType,
    TBGDH_VERSION,
    TREE_INFO_CONTEXT,
    GROUP_SECRET_CONTEXT,
    MESSAGE_KEY_CONTEXT,
    PROXY_AUTH_CONTEXT,
    SYNC_CHANNEL_CONTEXT,
    BRANCH_PROPAGATION_CONTEXT
} from './tbgdh-constants.js';

// Re-export node classes
export { TBGDHNode, ProxyBranchData } from './tbgdh-node.js';

// Re-export sync classes
export { 
    SyncChannel, 
    BranchPropagationEvent, 
    BranchSyncManager 
} from './tbgdh-sync.js';

// Re-export tree class
export { TBGDHTree } from './tbgdh-tree.js';

// Re-export manager class and singleton
export { TBGDHGroupManager, tbgdhManager } from './tbgdh-manager.js';
