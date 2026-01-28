# TBGDH Group Chat Encryption Protocol

## Overview

Tree-Based Group Diffie-Hellman (TBGDH) is a cryptographic protocol for establishing shared group secrets in asynchronous messaging environments. This implementation extends the basic TBGDH protocol with proxy branches and a synchronization mechanism for handling offline members in groups of any size.

## Table of Contents

1. [Tree Structure](#tree-structure)
2. [Key Derivation](#key-derivation)
3. [Proxy Branches](#proxy-branches)
4. [Synchronization Protocol](#synchronization-protocol)
5. [Message Encryption](#message-encryption)
6. [Security Considerations](#security-considerations)
7. [API Reference](#api-reference)

---

## Tree Structure

### Binary Tree Organization

The TBGDH tree is a binary tree where:

- **Leaf nodes** represent group members, storing their public/private key pairs
- **Internal nodes** store derived keys computed from their children
- **Root node** contains the final group secret used for message encryption

```
Example: 4-member group (Alice, Bob, Charlie, Dave)

                    [Root]
                   /      \
              [N1]          [N2]
             /    \        /    \
          Alice  Bob   Charlie  Dave
```

### Node Types

| Type | Description | Keys |
|------|-------------|------|
| `LEAF` | Actual group member | Public key always available; private key if online |
| `INTERNAL` | Derived from children | Computed via ECDH of child keys |
| `PROXY` | Placeholder for offline member | Temporary key encrypted for the target member |

### Tree Properties

- **Balanced**: The tree maintains approximate balance for optimal key computation
- **Dynamic**: Members can be added or removed with tree restructuring
- **Version-tracked**: Each modification increments the tree version

---

## Key Derivation

### Internal Node Computation

Internal node keys are computed using Elliptic Curve Diffie-Hellman (ECDH) on the X25519 curve:

```
For internal node N with left child L and right child R:

N.privateKey = DH(L.privateKey, R.publicKey)
             = DH(R.privateKey, L.publicKey)  // DH symmetry

N.publicKey = G * N.privateKey  // Scalar multiplication on curve
```

### Group Secret Derivation

The group secret is derived from the root node's private key using HKDF:

```
groupSecret = HKDF(
    ikm: root.privateKey,
    salt: empty,
    info: "TBGDH_v1_GroupSecret:{groupId}:{version}",
    length: 32
)
```

### Message Key Derivation

Each message uses a unique key derived from the group secret:

```
messageKey = HKDF(
    ikm: groupSecret,
    salt: empty,
    info: "TBGDH_v1_MessageKey:{groupId}:{version}:{counter}",
    length: 32
)
```

---

## Proxy Branches

### The Asynchronous Problem

In asynchronous messaging, group creators may need to establish encryption with offline members. This creates a challenge:

```
Scenario: Alice creates group with Bob (offline) and Charlie (offline)

Without proxy branches:
- Alice can create: B1 = DH(Alice, Bob)
- Alice CANNOT create: B2 = DH(B1, Charlie)
  └─ Alice doesn't have B1's private key material

With proxy branches:
- Alice generates temporary key for each offline member
- Keys are encrypted using X3DH-like protocol
- Offline members decrypt and replace temporary keys when online
```

### X3DH-Like Key Agreement

Proxy branches use an X3DH-inspired protocol for key establishment:

```
Alice (creator) → Bob (offline):

1. Alice generates ephemeral key pair (eA.pub, eA.priv)

2. Alice computes shared secrets:
   DH1 = ECDH(eA.priv, Bob.identityKey)
   DH2 = ECDH(eA.priv, Bob.signedPreKey)
   DH3 = ECDH(eA.priv, Bob.oneTimePreKey)  // if available

3. Alice derives proxy key:
   proxyKey = HKDF(DH1 || DH2 || DH3, groupId, "TBGDH_v1_ProxyAuth")

4. Alice generates branch key and encrypts:
   branchKey = randomBytes(32)
   encrypted = ChaCha20Poly1305(proxyKey, branchKey, nonce, AAD)

5. Alice stores:
   - Proxy leaf with publicKey = G * branchKey
   - ProxyBranchData with encrypted branchKey and metadata
```

### Proxy Verification

When Bob comes online:

```
1. Bob receives ProxyBranchData from server

2. Bob computes shared secrets (reverse X3DH):
   DH1 = ECDH(Bob.identityPrivate, eA.pub)
   DH2 = ECDH(Bob.signedPreKeyPrivate, eA.pub)
   DH3 = ECDH(Bob.oneTimePreKeyPrivate, eA.pub)

3. Bob derives proxy key:
   proxyKey = HKDF(DH1 || DH2 || DH3, groupId, "TBGDH_v1_ProxyAuth")

4. Bob decrypts and verifies:
   branchKey = ChaCha20Poly1305_decrypt(proxyKey, encrypted, nonce, AAD)

5. Bob updates tree with verified branchKey
```

---

## Synchronization Protocol

### The Multi-Member Challenge

For groups larger than 3 members, a more complex synchronization is needed:

```
5-member group initiated by Alice:

                    [Root]
                   /      \
              [N1]          [N2]
             /    \        /    \
          [N3]   [N4]   Eve    (empty)
         /   \   /   \
      Alice Bob Carol Dave

Problem: Alice can compute N3 = DH(Alice, Bob)
         But Alice CANNOT compute N4 = DH(Carol, Dave)
         Because Alice has no private key in Carol or Dave's subtree

Solution: Synchronization Protocol
```

### Sync Channel Architecture

Each pair of group members establishes a secure sync channel:

```
SyncChannel between Alice and Bob:

1. Derive shared channel key:
   channelKey = HKDF(
       ECDH(Alice.priv, Bob.pub),
       empty,
       "TBGDH_v1_SyncChannel:{groupId}:{sorted(Alice,Bob)}"
   )

2. Encrypt sync messages:
   encrypted = ChaCha20Poly1305(
       channelKey,
       message,
       nonce,
       AAD: "{groupId}:{sender}:{recipient}:{counter}"
   )
```

### Branch Propagation Events

When a member computes a branch, they propagate it to others:

```typescript
interface BranchPropagationEvent {
    eventType: 'branch_computed' | 'member_online';
    groupId: string;
    senderId: string;
    targetNodeId: string;
    branchPublicKey: string;          // Public component
    encryptedPrivateKey: string;      // Private, encrypted per-recipient
    treeVersion: number;
    timestamp: number;
    affectedNodes: string[];          // Parent nodes affected
}
```

### Complete Synchronization Flow

```
Example: Alice creates group with Bob, Carol, Dave (all initially offline)

Phase 1: Group Creation
├─ Alice creates tree structure
├─ Alice generates proxy branches for Bob, Carol, Dave
├─ Alice computes N3 using her key and Bob's proxy key
├─ Alice CANNOT compute N4 (no private key for Carol/Dave subtree)
└─ Tree state: partial (N4 and higher are unknown)

Phase 2: Bob Comes Online
├─ Bob decrypts his proxy branch key
├─ Bob's leaf now has verified private key
├─ Bob can compute N3 (but Alice already did)
├─ Bob sends "member_online" event
└─ Tree state: still partial (waiting for Carol or Dave)

Phase 3: Carol Comes Online
├─ Carol decrypts her proxy branch key
├─ Carol computes N4 = DH(Carol, Dave's_proxy)
├─ Carol creates BranchPropagationEvent:
│   ├─ targetNodeId: N4
│   ├─ branchPublicKey: N4.publicKey
│   └─ encryptedPrivateKey: encrypted for Alice, Bob, Dave
├─ Carol sends encrypted events via sync channels
├─ Alice receives and decrypts N4.privateKey
├─ Alice can now compute N1 = DH(N3, N4)
├─ Alice can compute Root = DH(N1, Eve's_proxy_or_real)
└─ Tree state: complete! Group secret available

Phase 4: Dave Comes Online
├─ Dave decrypts his proxy branch key
├─ Dave receives propagated N4 from Carol
├─ Dave can verify tree consistency
└─ All members now have group secret
```

### Sync Manager State

```typescript
class BranchSyncManager {
    pendingBranches: Map<nodeId, {
        expectedComputer: memberId,
        publicKey: Uint8Array,
        waitingSince: timestamp
    }>;
    
    resolvedBranches: Map<nodeId, {
        computedBy: memberId,
        privateKey?: Uint8Array,
        publicKey: Uint8Array,
        computedAt: timestamp
    }>;
    
    syncChannels: Map<memberId, SyncChannel>;
}
```

---

## Message Encryption

### Encryption Process

```
1. Derive message key:
   msgKey = tree.deriveMessageKey(counter)

2. Encrypt with ChaCha20-Poly1305:
   nonce = randomBytes(12)
   AAD = "{groupId}:{treeVersion}:{counter}"
   ciphertext = ChaCha20Poly1305.encrypt(msgKey, nonce, plaintext, AAD)

3. Package message:
   {
       groupId: string,
       treeVersion: number,
       counter: number,
       ciphertext: base64,
       nonce: base64,
       algorithm: "ChaCha20-Poly1305-TBGDH"
   }
```

### Decryption Process

```
1. Verify tree version (warn if mismatch, may need sync)

2. Derive message key:
   msgKey = tree.deriveMessageKey(message.counter)

3. Decrypt:
   AAD = "{groupId}:{treeVersion}:{counter}"
   plaintext = ChaCha20Poly1305.decrypt(msgKey, nonce, ciphertext, AAD)
```

---

## Security Considerations

### Forward Secrecy

- **One-time pre-keys**: Each proxy branch consumes a one-time pre-key, providing forward secrecy for initial key establishment
- **Tree versioning**: Key derivation includes tree version, so member changes invalidate old keys
- **Message counters**: Each message uses a unique derived key

### Authentication

- **AEAD**: All encryption uses ChaCha20-Poly1305 with authenticated associated data
- **Signed pre-keys**: Ed25519 signatures on pre-keys prevent impersonation
- **Sync channel authentication**: Pairwise ECDH ensures only intended recipients can decrypt

### Replay Protection

- **Sync message counters**: Each sync channel tracks message counters
- **Message counters**: Each encrypted message has a counter in its AAD
- **Timestamps**: Events include timestamps for freshness verification

### Potential Vulnerabilities

| Threat | Mitigation |
|--------|------------|
| Compromised pre-key | One-time pre-keys limit exposure |
| Malicious tree update | Signature verification on propagation |
| Offline member impersonation | X3DH verification with identity keys |
| Replay attacks | Counter tracking and timestamps |

---

## API Reference

### TBGDHTree

```javascript
class TBGDHTree {
    // Construction
    buildTree(members, creatorId)
    addMember(member)
    removeMember(memberId)
    
    // Proxy operations
    createProxyBranch(memberId, preKeyBundle, creatorPrivateKey)
    verifyAndIntegrateProxy(proxyData, myKeys)
    
    // Synchronization
    initializeSyncManager(localMemberId, localPrivateKey)
    computeLocalBranches(localMemberId)
    createSyncMessages(computedBranches)
    processSyncMessage(encryptedMessage)
    handleMemberOnline(memberId, verifiedPrivateKey)
    
    // Encryption
    getGroupSecret()
    deriveMessageKey(counter)
    
    // Serialization
    serialize(includePrivate)
    static deserialize(data)
    
    // Debugging
    getTreeSummary()
    getSyncStatus()
}
```

### TBGDHGroupManager

```javascript
class TBGDHGroupManager {
    // Group lifecycle
    createGroup(groupId, members, creatorId, creatorKeyPair)
    setupProxyBranches(groupId, preKeyBundles, creatorPrivateKey)
    
    // Member management
    handleMemberJoin(groupId, member, preKeyBundle, myPrivateKey)
    handleMemberLeave(groupId, memberId)
    handleMemberOnline(groupId, memberId, verifiedPrivateKey)
    
    // Messaging
    encryptGroupMessage(groupId, message, counter)
    decryptGroupMessage(encryptedMessage)
    
    // Synchronization
    initializeSync(groupId, localMemberId, localPrivateKey)
    computeAndPropagateBranches(groupId, localMemberId)
    processSyncMessage(groupId, encryptedMessage)
    
    // State management
    getTree(groupId)
    processUpdate(groupId, updateData, myKeys)
    exportTreeState(groupId)
    exportFullState(groupId, includePrivate)
    getSyncStatus(groupId)
}
```

### SyncChannel

```javascript
class SyncChannel {
    constructor(groupId, localMemberId, remoteMemberId, localPrivateKey, remotePublicKey)
    
    encryptSyncMessage(message)  // Returns encrypted message object
    decryptSyncMessage(encryptedMessage)  // Returns decrypted payload
}
```

### BranchSyncManager

```javascript
class BranchSyncManager {
    constructor(groupId, localMemberId)
    
    initializeSyncChannels(memberPublicKeys, localPrivateKey)
    registerPendingBranch(nodeId, expectedComputer, proxyPublicKey)
    resolveBranch(nodeId, computedBy, publicKey, privateKey)
    createBranchPropagationMessages(nodeId, publicKey, privateKey, treeVersion, affectedNodes)
    processSyncMessage(encryptedMessage)
    getPendingBranchesForLocal()
    exportState()
}
```

---

## Implementation Files

| File | Description | Lines |
|------|-------------|-------|
| `tbgdh-constants.js` | Protocol constants and enums | ~35 |
| `tbgdh-node.js` | TBGDHNode and ProxyBranchData classes | ~182 |
| `tbgdh-sync.js` | SyncChannel, BranchPropagationEvent, BranchSyncManager | ~506 |
| `tbgdh-tree.js` | TBGDHTree class with sync integration | ~500 |
| `tbgdh-manager.js` | TBGDHGroupManager coordinating class | ~246 |
| `tbgdh.js` | Re-export aggregator | ~41 |

---

## Example Usage

```javascript
import { TBGDHGroupManager } from './crypto/tbgdh.js';

// Create group manager
const manager = new TBGDHGroupManager();

// Create group with 4 members
const members = [
    { id: 'alice', publicKey: alicePub, privateKey: alicePriv },
    { id: 'bob', publicKey: bobPub, privateKey: null },
    { id: 'carol', publicKey: carolPub, privateKey: null },
    { id: 'dave', publicKey: davePub, privateKey: null }
];

// Initialize as Alice
await manager.createGroup('group1', members, 'alice', aliceKeyPair);

// Setup proxy branches for offline members
await manager.setupProxyBranches('group1', preKeyBundles, aliceKeyPair.privateKey);

// Initialize synchronization
manager.initializeSync('group1', 'alice', aliceKeyPair.privateKey);

// When a member computes branches, propagate them
const result = manager.computeAndPropagateBranches('group1', 'alice');
// result.syncMessages contains encrypted messages to send to each member

// Encrypt a message (once group secret is available)
if (result.hasGroupSecret) {
    const encrypted = manager.encryptGroupMessage('group1', 'Hello everyone!', 1);
    // Send encrypted to server for distribution
}

// When receiving sync message from another member
const event = manager.processSyncMessage('group1', incomingSyncMessage);
// Tree is automatically updated
```
