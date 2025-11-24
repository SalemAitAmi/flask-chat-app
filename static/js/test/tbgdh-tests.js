/**
 * TBGDH (Tree-Based Group Diffie-Hellman) test suite.
 * @module test/tbgdh-tests
 */

import { TBGDHTree, TBGDHNode, TBGDHGroupManager, ProxyBranchData, NodeType } from '../crypto/tbgdh.js';
import { GroupChatCrypto } from '../crypto/group.js';
import * as cryptoUtils from '../crypto/utils.js';
import { x25519 } from 'https://esm.sh/@noble/curves@1.2.0/ed25519';
import { randomBytes } from 'https://esm.sh/@noble/hashes@1.3.0/utils';

/**
 * Generate a test key pair.
 * @returns {Object} {id, publicKey, privateKey}
 */
function generateTestMember(id) {
    const privateKey = randomBytes(32);
    const publicKey = x25519.getPublicKey(privateKey);
    return { id, publicKey, privateKey };
}

/**
 * Generate a mock pre-key bundle for testing.
 * @param {Object} member - Member with id, publicKey, privateKey
 * @returns {Object} Pre-key bundle
 */
function generateMockPreKeyBundle(member) {
    const signedPreKeyPrivate = randomBytes(32);
    const signedPreKeyPublic = x25519.getPublicKey(signedPreKeyPrivate);
    
    const oneTimePreKeyPrivate = randomBytes(32);
    const oneTimePreKeyPublic = x25519.getPublicKey(oneTimePreKeyPrivate);

    return {
        bundle: {
            identity_key: cryptoUtils.bytesToHex(member.publicKey),
            signed_pre_key: {
                key_id: 1,
                public_key: cryptoUtils.bytesToHex(signedPreKeyPublic),
                signature: cryptoUtils.bytesToHex(randomBytes(64)), // Mock signature
                timestamp: Date.now()
            },
            one_time_pre_keys: [{
                key_id: 1,
                public_key: cryptoUtils.bytesToHex(oneTimePreKeyPublic)
            }]
        },
        privateKeys: {
            identity: member.privateKey,
            signedPreKey: signedPreKeyPrivate,
            oneTimePreKey: oneTimePreKeyPrivate
        }
    };
}

/**
 * Test basic tree construction.
 */
export async function testTreeConstruction() {
    const results = {
        name: 'TBGDH Tree Construction',
        passed: 0,
        failed: 0,
        errors: []
    };

    try {
        // Test with 2 members
        const member1 = generateTestMember('alice');
        const member2 = generateTestMember('bob');

        const tree = new TBGDHTree('group-1');
        tree.buildTree([member1, member2], 'alice');

        if (tree.leaves.size === 2) {
            results.passed++;
            console.log('✓ Tree has correct number of leaves');
        } else {
            results.failed++;
            results.errors.push(`Expected 2 leaves, got ${tree.leaves.size}`);
        }

        if (tree.root) {
            results.passed++;
            console.log('✓ Tree has root node');
        } else {
            results.failed++;
            results.errors.push('Tree has no root');
        }

        // Root should be internal node with 2 children
        if (tree.root.isInternal() && tree.root.left && tree.root.right) {
            results.passed++;
            console.log('✓ Root is internal with two children');
        } else {
            results.failed++;
            results.errors.push('Root structure incorrect');
        }

        // Group secret should be derivable since we have both private keys
        if (tree.getGroupSecret()) {
            results.passed++;
            console.log('✓ Group secret derived successfully');
        } else {
            results.failed++;
            results.errors.push('Failed to derive group secret');
        }

        // Test with 4 members
        const member3 = generateTestMember('charlie');
        const member4 = generateTestMember('david');
        
        const tree4 = new TBGDHTree('group-2');
        tree4.buildTree([member1, member2, member3, member4], 'alice');

        if (tree4.leaves.size === 4) {
            results.passed++;
            console.log('✓ 4-member tree has correct leaves');
        } else {
            results.failed++;
            results.errors.push(`Expected 4 leaves, got ${tree4.leaves.size}`);
        }

        console.log('Tree summary:', tree4.getTreeSummary());

    } catch (error) {
        results.failed++;
        results.errors.push(`Test error: ${error.message}`);
        console.error('✗ Test error:', error);
    }

    return results;
}

/**
 * Test DH key computation.
 */
export async function testDHKeyComputation() {
    const results = {
        name: 'TBGDH DH Key Computation',
        passed: 0,
        failed: 0,
        errors: []
    };

    try {
        const alice = generateTestMember('alice');
        const bob = generateTestMember('bob');

        const tree = new TBGDHTree('test-dh');
        tree.buildTree([alice, bob], 'alice');

        // Both leaves should have their keys
        const aliceLeaf = tree.leaves.get('alice');
        const bobLeaf = tree.leaves.get('bob');

        if (aliceLeaf.hasPrivateKey() && bobLeaf.hasPrivateKey()) {
            results.passed++;
            console.log('✓ Both leaves have private keys');
        } else {
            results.failed++;
            results.errors.push('Leaves missing private keys');
        }

        // Root should have computed keys
        if (tree.root.hasPrivateKey() && tree.root.publicKey) {
            results.passed++;
            console.log('✓ Root has computed key pair');
        } else {
            results.failed++;
            results.errors.push('Root missing computed keys');
        }

        // Verify DH computation is correct (symmetric)
        const dh1 = x25519.getSharedSecret(alice.privateKey, bob.publicKey);
        const dh2 = x25519.getSharedSecret(bob.privateKey, alice.publicKey);

        if (cryptoUtils.bytesToHex(dh1) === cryptoUtils.bytesToHex(dh2)) {
            results.passed++;
            console.log('✓ DH computation is symmetric');
        } else {
            results.failed++;
            results.errors.push('DH computation not symmetric');
        }

    } catch (error) {
        results.failed++;
        results.errors.push(`Test error: ${error.message}`);
        console.error('✗ Test error:', error);
    }

    return results;
}

/**
 * Test proxy branch creation and verification.
 */
export async function testProxyBranches() {
    const results = {
        name: 'TBGDH Proxy Branches',
        passed: 0,
        failed: 0,
        errors: []
    };

    try {
        const alice = generateTestMember('alice');
        const bobPublicOnly = {
            id: 'bob',
            publicKey: generateTestMember('bob').publicKey,
            privateKey: null // Bob is offline
        };
        const bobFull = generateTestMember('bob');
        bobFull.publicKey = bobPublicOnly.publicKey;

        // Generate mock pre-key bundle for Bob
        const bobPreKey = generateMockPreKeyBundle(bobFull);

        const tree = new TBGDHTree('proxy-test');
        tree.buildTree([alice, bobPublicOnly], 'alice');

        // Initially, we can't compute group secret without Bob's private key
        // (Note: This test assumes the tree doesn't have Bob's private key)
        
        // Create proxy branch for Bob
        await tree.createProxyBranch('bob', bobPreKey.bundle, alice.privateKey);

        if (tree.proxyBranches.has('bob')) {
            results.passed++;
            console.log('✓ Proxy branch created for Bob');
        } else {
            results.failed++;
            results.errors.push('Proxy branch not created');
        }

        const proxyData = tree.proxyBranches.get('bob');
        if (proxyData.ephemeralPublicKey && proxyData.encryptedBranchKey) {
            results.passed++;
            console.log('✓ Proxy branch has required data');
        } else {
            results.failed++;
            results.errors.push('Proxy branch missing required data');
        }

        // Verify Bob can decrypt the proxy branch
        try {
            const branchKey = tree.verifyAndIntegrateProxy(proxyData, {
                identityPrivate: bobFull.privateKey,
                signedPreKeyPrivate: bobPreKey.privateKeys.signedPreKey,
                oneTimePreKeyPrivate: bobPreKey.privateKeys.oneTimePreKey
            });

            if (branchKey && branchKey.length === 32) {
                results.passed++;
                console.log('✓ Bob successfully verified and decrypted proxy branch');
            } else {
                results.failed++;
                results.errors.push('Branch key not decrypted correctly');
            }
        } catch (error) {
            results.failed++;
            results.errors.push(`Proxy verification failed: ${error.message}`);
        }

    } catch (error) {
        results.failed++;
        results.errors.push(`Test error: ${error.message}`);
        console.error('✗ Test error:', error);
    }

    return results;
}

/**
 * Test member add/remove operations.
 */
export async function testMemberOperations() {
    const results = {
        name: 'TBGDH Member Operations',
        passed: 0,
        failed: 0,
        errors: []
    };

    try {
        const alice = generateTestMember('alice');
        const bob = generateTestMember('bob');

        const tree = new TBGDHTree('member-ops-test');
        tree.buildTree([alice, bob], 'alice');
        
        const initialVersion = tree.version;
        console.log('Initial tree:', tree.getTreeSummary());

        // Add Charlie
        const charlie = generateTestMember('charlie');
        tree.addMember(charlie);

        if (tree.leaves.size === 3) {
            results.passed++;
            console.log('✓ Charlie added successfully');
        } else {
            results.failed++;
            results.errors.push(`Expected 3 members, got ${tree.leaves.size}`);
        }

        if (tree.version > initialVersion) {
            results.passed++;
            console.log('✓ Version incremented after add');
        } else {
            results.failed++;
            results.errors.push('Version not incremented');
        }

        console.log('After adding Charlie:', tree.getTreeSummary());

        // Remove Bob
        const versionBeforeRemove = tree.version;
        tree.removeMember('bob');

        if (tree.leaves.size === 2 && !tree.leaves.has('bob')) {
            results.passed++;
            console.log('✓ Bob removed successfully');
        } else {
            results.failed++;
            results.errors.push('Bob not removed correctly');
        }

        if (tree.version > versionBeforeRemove) {
            results.passed++;
            console.log('✓ Version incremented after remove');
        } else {
            results.failed++;
            results.errors.push('Version not incremented after remove');
        }

        console.log('After removing Bob:', tree.getTreeSummary());

    } catch (error) {
        results.failed++;
        results.errors.push(`Test error: ${error.message}`);
        console.error('✗ Test error:', error);
    }

    return results;
}

/**
 * Test message encryption/decryption.
 */
export async function testGroupMessageEncryption() {
    const results = {
        name: 'TBGDH Message Encryption',
        passed: 0,
        failed: 0,
        errors: []
    };

    try {
        const alice = generateTestMember('alice');
        const bob = generateTestMember('bob');
        const charlie = generateTestMember('charlie');

        const manager = new TBGDHGroupManager();
        await manager.createGroup('enc-test', [alice, bob, charlie], 'alice', {
            publicKey: alice.publicKey,
            privateKey: alice.privateKey
        });

        const testMessage = 'Hello, group! This is a test message.';
        const encrypted = manager.encryptGroupMessage('enc-test', testMessage, 1);

        if (encrypted.ciphertext && encrypted.nonce) {
            results.passed++;
            console.log('✓ Message encrypted successfully');
        } else {
            results.failed++;
            results.errors.push('Encrypted message missing fields');
        }

        if (encrypted.algorithm === 'ChaCha20-Poly1305-TBGDH') {
            results.passed++;
            console.log('✓ Correct algorithm identifier');
        } else {
            results.failed++;
            results.errors.push('Wrong algorithm identifier');
        }

        // Decrypt the message
        try {
            const decrypted = manager.decryptGroupMessage(encrypted);
            
            if (decrypted === testMessage) {
                results.passed++;
                console.log('✓ Message decrypted correctly');
            } else {
                results.failed++;
                results.errors.push(`Decryption mismatch: ${decrypted}`);
            }
        } catch (error) {
            results.failed++;
            results.errors.push(`Decryption failed: ${error.message}`);
        }

        // Test multiple messages with different counters
        const messages = ['First', 'Second', 'Third'];
        let allDecrypted = true;

        for (let i = 0; i < messages.length; i++) {
            const enc = manager.encryptGroupMessage('enc-test', messages[i], i + 10);
            const dec = manager.decryptGroupMessage(enc);
            if (dec !== messages[i]) {
                allDecrypted = false;
                break;
            }
        }

        if (allDecrypted) {
            results.passed++;
            console.log('✓ Multiple messages encrypted/decrypted correctly');
        } else {
            results.failed++;
            results.errors.push('Multiple message test failed');
        }

    } catch (error) {
        results.failed++;
        results.errors.push(`Test error: ${error.message}`);
        console.error('✗ Test error:', error);
    }

    return results;
}

/**
 * Test tree serialization/deserialization.
 */
export async function testTreeSerialization() {
    const results = {
        name: 'TBGDH Tree Serialization',
        passed: 0,
        failed: 0,
        errors: []
    };

    try {
        const alice = generateTestMember('alice');
        const bob = generateTestMember('bob');
        const charlie = generateTestMember('charlie');

        const tree = new TBGDHTree('serial-test');
        tree.buildTree([alice, bob, charlie], 'alice');

        // Serialize without private keys (for transmission)
        const serializedPublic = tree.serialize(false);

        if (serializedPublic.groupId === 'serial-test') {
            results.passed++;
            console.log('✓ Serialized groupId correct');
        } else {
            results.failed++;
            results.errors.push('GroupId not serialized correctly');
        }

        // Deserialize
        const deserializedTree = TBGDHTree.deserialize(serializedPublic);

        if (deserializedTree.leaves.size === 3) {
            results.passed++;
            console.log('✓ Deserialized tree has correct member count');
        } else {
            results.failed++;
            results.errors.push('Deserialized member count wrong');
        }

        if (deserializedTree.version === tree.version) {
            results.passed++;
            console.log('✓ Version preserved after serialization');
        } else {
            results.failed++;
            results.errors.push('Version not preserved');
        }

        // Serialize with private keys (for local storage)
        const serializedFull = tree.serialize(true);
        const deserializedFull = TBGDHTree.deserialize(serializedFull);

        // Check that group secret can be derived after deserialization with private keys
        if (deserializedFull.getGroupSecret()) {
            results.passed++;
            console.log('✓ Group secret derivable after full deserialization');
        } else {
            results.failed++;
            results.errors.push('Cannot derive group secret after deserialization');
        }

    } catch (error) {
        results.failed++;
        results.errors.push(`Test error: ${error.message}`);
        console.error('✗ Test error:', error);
    }

    return results;
}

/**
 * Test GroupChatCrypto integration.
 */
export async function testGroupChatCryptoIntegration() {
    const results = {
        name: 'GroupChatCrypto Integration',
        passed: 0,
        failed: 0,
        errors: []
    };

    try {
        const groupCrypto = new GroupChatCrypto();

        const alice = generateTestMember('alice');
        const bob = generateTestMember('bob');

        // Initialize group
        const initResult = await groupCrypto.initializeGroup(
            'integration-test',
            [alice, bob],
            { publicKey: alice.publicKey, privateKey: alice.privateKey }
        );

        if (initResult.success) {
            results.passed++;
            console.log('✓ Group initialized via GroupChatCrypto');
        } else {
            results.failed++;
            results.errors.push('Group initialization failed');
        }

        // Encrypt message
        const encrypted = groupCrypto.encryptMessage('integration-test', 'Test message');

        if (encrypted.groupId === 'integration-test') {
            results.passed++;
            console.log('✓ Message encrypted via GroupChatCrypto');
        } else {
            results.failed++;
            results.errors.push('Encryption failed');
        }

        // Decrypt message
        const decrypted = groupCrypto.decryptMessage('integration-test', encrypted);

        if (decrypted === 'Test message') {
            results.passed++;
            console.log('✓ Message decrypted via GroupChatCrypto');
        } else {
            results.failed++;
            results.errors.push('Decryption failed');
        }

        // Check group summary
        const summary = groupCrypto.getGroupSummary('integration-test');
        if (summary && summary.memberCount === 2) {
            results.passed++;
            console.log('✓ Group summary correct');
        } else {
            results.failed++;
            results.errors.push('Group summary incorrect');
        }

    } catch (error) {
        results.failed++;
        results.errors.push(`Test error: ${error.message}`);
        console.error('✗ Test error:', error);
    }

    return results;
}

/**
 * Test version synchronization.
 */
export async function testVersionSynchronization() {
    const results = {
        name: 'TBGDH Version Synchronization',
        passed: 0,
        failed: 0,
        errors: []
    };

    try {
        const alice = generateTestMember('alice');
        const bob = generateTestMember('bob');

        // Create tree on Alice's side
        const aliceTree = new TBGDHTree('sync-test');
        aliceTree.buildTree([alice, bob], 'alice');
        const v1 = aliceTree.version;

        // Serialize and send to Bob (simulated)
        const treeState = aliceTree.serialize(false);

        // Bob deserializes
        const bobTree = TBGDHTree.deserialize(treeState);

        if (bobTree.version === v1) {
            results.passed++;
            console.log('✓ Versions synchronized initially');
        } else {
            results.failed++;
            results.errors.push('Initial version mismatch');
        }

        // Alice adds Charlie
        const charlie = generateTestMember('charlie');
        aliceTree.addMember(charlie);
        const v2 = aliceTree.version;

        if (v2 > v1) {
            results.passed++;
            console.log('✓ Version incremented on Alice\'s side');
        } else {
            results.failed++;
            results.errors.push('Version not incremented');
        }

        // Bob's tree is now out of sync
        if (bobTree.version < aliceTree.version) {
            results.passed++;
            console.log('✓ Bob\'s tree detected as out of sync');
        } else {
            results.failed++;
            results.errors.push('Sync detection failed');
        }

        // Bob receives update and resynchronizes
        const updateState = aliceTree.serialize(false);
        const resyncedTree = TBGDHTree.deserialize(updateState);

        if (resyncedTree.version === aliceTree.version && resyncedTree.leaves.size === 3) {
            results.passed++;
            console.log('✓ Bob successfully resynchronized');
        } else {
            results.failed++;
            results.errors.push('Resynchronization failed');
        }

    } catch (error) {
        results.failed++;
        results.errors.push(`Test error: ${error.message}`);
        console.error('✗ Test error:', error);
    }

    return results;
}