/**
 * TBGDH (Tree-Based Group Diffie-Hellman) test suite.
 * @module test/tbgdh-tests
 */

import { TBGDHTree, TBGDHNode, TBGDHGroupManager, ProxyBranchData, NodeType } from '../crypto/tbgdh.js';
import { GroupChatCrypto } from '../crypto/group.js';
import * as cryptoUtils from '../crypto/utils.js';
import { x25519 } from '@noble/curves/ed25519';
import * as ed25519 from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha512';
import { randomBytes, bytesToHex } from '@noble/hashes/utils';

// Enable synchronous ed25519 methods
ed25519.etc.sha512Sync = (...m) => sha512(ed25519.etc.concatBytes(...m));

/**
 * Generate a test key pair for x25519 DH.
 * @param {string} id - Member identifier
 * @returns {Object} {id, publicKey, privateKey}
 */
function generateTestMember(id) {
    const privateKey = randomBytes(32);
    const publicKey = x25519.getPublicKey(privateKey);
    return { id, publicKey: new Uint8Array(publicKey), privateKey: new Uint8Array(privateKey) };
}

/**
 * Generate a proper pre-key bundle with valid signatures for testing.
 * @param {Object} member - Member with id, publicKey, privateKey (x25519 keys)
 * @returns {Object} Pre-key bundle with private keys for verification
 */
function generateProperPreKeyBundle(member) {
    // Generate Ed25519 signing key pair (separate from x25519 DH keys)
    const signingPrivateKey = ed25519.utils.randomPrivateKey();
    const signingPublicKey = ed25519.getPublicKey(signingPrivateKey);
    
    // Generate x25519 signed pre-key
    const signedPreKeyPrivate = randomBytes(32);
    const signedPreKeyPublic = x25519.getPublicKey(signedPreKeyPrivate);
    
    // Generate x25519 one-time pre-key
    const oneTimePreKeyPrivate = randomBytes(32);
    const oneTimePreKeyPublic = x25519.getPublicKey(oneTimePreKeyPrivate);

    const timestamp = Date.now();
    const keyId = 1;

    // Create proper signature payload (same as in cryptoUtils.generateSignedPreKey)
    const keyIdBytes = new Uint8Array(4);
    new DataView(keyIdBytes.buffer).setUint32(0, keyId, false);
    
    const timestampBytes = new Uint8Array(8);
    new DataView(timestampBytes.buffer).setBigUint64(0, BigInt(timestamp), false);
    
    const signaturePayload = new Uint8Array(
        keyIdBytes.length + signedPreKeyPublic.length + timestampBytes.length
    );
    signaturePayload.set(keyIdBytes);
    signaturePayload.set(signedPreKeyPublic, keyIdBytes.length);
    signaturePayload.set(timestampBytes, keyIdBytes.length + signedPreKeyPublic.length);
    
    // Sign with Ed25519
    const signature = ed25519.sign(signaturePayload, signingPrivateKey);

    return {
        bundle: {
            identity_key: bytesToHex(member.publicKey),
            signing_public_key: bytesToHex(signingPublicKey), // Ed25519 public key for verification
            signed_pre_key: {
                key_id: keyId,
                public_key: bytesToHex(signedPreKeyPublic),
                signature: bytesToHex(signature),
                timestamp: timestamp
            },
            one_time_pre_keys: [{
                key_id: 1,
                public_key: bytesToHex(oneTimePreKeyPublic)
            }]
        },
        privateKeys: {
            identity: member.privateKey,
            signing: signingPrivateKey,
            signedPreKey: new Uint8Array(signedPreKeyPrivate),
            oneTimePreKey: new Uint8Array(oneTimePreKeyPrivate)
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
            const summary = tree.getTreeSummary();
            results.errors.push(`Failed to derive group secret. Summary: ${JSON.stringify(summary)}`);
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

        // 4-member tree should also have group secret
        if (tree4.getGroupSecret()) {
            results.passed++;
            console.log('✓ 4-member tree has group secret');
        } else {
            results.failed++;
            const summary = tree4.getTreeSummary();
            results.errors.push(`4-member tree failed to derive group secret. Summary: ${JSON.stringify(summary)}`);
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

        if (bytesToHex(dh1) === bytesToHex(dh2)) {
            results.passed++;
            console.log('✓ DH computation is symmetric');
        } else {
            results.failed++;
            results.errors.push('DH computation not symmetric');
        }

        // Verify root private key matches DH result
        if (bytesToHex(tree.root.privateKey) === bytesToHex(dh1)) {
            results.passed++;
            console.log('✓ Root private key matches DH result');
        } else {
            results.failed++;
            results.errors.push('Root private key does not match DH result');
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
        const bob = generateTestMember('bob');

        // Generate proper pre-key bundle for Bob
        const bobPreKey = generateProperPreKeyBundle(bob);

        // Create Bob as public-key-only member (simulating offline)
        const bobPublicOnly = {
            id: 'bob',
            publicKey: bob.publicKey,
            privateKey: null // Bob is offline, we don't have his private key
        };

        const tree = new TBGDHTree('proxy-test');
        tree.buildTree([alice, bobPublicOnly], 'alice');

        // Check initial state - should NOT have group secret since Bob has no private key
        const summaryBefore = tree.getTreeSummary();
        console.log('Before proxy:', summaryBefore);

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
                identityPrivate: bob.privateKey,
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

        // After proxy creation, tree should have group secret
        const summaryAfter = tree.getTreeSummary();
        console.log('After proxy:', summaryAfter);

        if (summaryAfter.hasGroupSecret) {
            results.passed++;
            console.log('✓ Tree has group secret after proxy creation');
        } else {
            results.failed++;
            results.errors.push('Tree should have group secret after proxy creation');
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

        if (tree.getGroupSecret()) {
            results.passed++;
            console.log('✓ Initial tree has group secret');
        } else {
            results.failed++;
            results.errors.push('Initial tree missing group secret');
        }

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

        // Tree should still have group secret after adding
        if (tree.getGroupSecret()) {
            results.passed++;
            console.log('✓ Tree still has group secret after add');
        } else {
            results.failed++;
            results.errors.push('Tree lost group secret after add');
        }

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

        // Tree should still have group secret after removing
        if (tree.getGroupSecret()) {
            results.passed++;
            console.log('✓ Tree still has group secret after remove');
        } else {
            results.failed++;
            results.errors.push('Tree lost group secret after remove');
        }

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

        const tree = manager.getTree('enc-test');
        console.log('Encryption test tree:', tree.getTreeSummary());

        // Verify group secret exists before encryption
        if (!tree.getGroupSecret()) {
            results.failed++;
            results.errors.push('Group secret not available for encryption');
            return results;
        }

        results.passed++;
        console.log('✓ Group secret available for encryption');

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
            try {
                const enc = manager.encryptGroupMessage('enc-test', messages[i], i + 10);
                const dec = manager.decryptGroupMessage(enc);
                if (dec !== messages[i]) {
                    allDecrypted = false;
                    break;
                }
            } catch (e) {
                allDecrypted = false;
                console.error(`Message ${i} failed:`, e);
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

        console.log('Original tree:', tree.getTreeSummary());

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

        // Deserialize without private keys should NOT have group secret
        if (!deserializedTree.getGroupSecret()) {
            results.passed++;
            console.log('✓ Deserialized tree (no private keys) correctly has no group secret');
        } else {
            results.failed++;
            results.errors.push('Deserialized tree without private keys should not have group secret');
        }

        // Serialize with private keys (for local storage)
        const serializedFull = tree.serialize(true);
        const deserializedFull = TBGDHTree.deserialize(serializedFull);

        console.log('Deserialized full tree:', deserializedFull.getTreeSummary());

        // Check that group secret can be derived after deserialization with private keys
        if (deserializedFull.getGroupSecret()) {
            results.passed++;
            console.log('✓ Group secret derivable after full deserialization');
        } else {
            results.failed++;
            results.errors.push('Cannot derive group secret after full deserialization');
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

        // Check if group has secret
        if (groupCrypto.hasGroupSecret('integration-test')) {
            results.passed++;
            console.log('✓ Group has group secret');
        } else {
            results.failed++;
            results.errors.push('Group missing group secret');
            return results; // Can't continue without group secret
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
            results.errors.push(`Decryption failed: got "${decrypted}"`);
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

        console.log('Alice tree v1:', aliceTree.getTreeSummary());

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

        console.log('Alice tree v2:', aliceTree.getTreeSummary());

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

        // Bob receives update and resynchronizes (with private keys this time)
        const updateState = aliceTree.serialize(true);
        const resyncedTree = TBGDHTree.deserialize(updateState);

        if (resyncedTree.version === aliceTree.version && resyncedTree.leaves.size === 3) {
            results.passed++;
            console.log('✓ Bob successfully resynchronized');
        } else {
            results.failed++;
            results.errors.push('Resynchronization failed');
        }

        // Verify resynced tree has group secret
        if (resyncedTree.getGroupSecret()) {
            results.passed++;
            console.log('✓ Resynced tree has group secret');
        } else {
            results.failed++;
            results.errors.push('Resynced tree missing group secret');
        }

    } catch (error) {
        results.failed++;
        results.errors.push(`Test error: ${error.message}`);
        console.error('✗ Test error:', error);
    }

    return results;
}

/**
 * Test Ed25519 signature verification for signed pre-keys.
 */
export async function testSignedPreKeySignature() {
    const results = {
        name: 'Signed Pre-Key Signature Verification',
        passed: 0,
        failed: 0,
        errors: []
    };

    try {
        const member = generateTestMember('testuser');
        const preKeyData = generateProperPreKeyBundle(member);

        // Verify the signature we generated
        const keyIdBytes = new Uint8Array(4);
        new DataView(keyIdBytes.buffer).setUint32(0, preKeyData.bundle.signed_pre_key.key_id, false);
        
        const publicKeyBytes = cryptoUtils.hexToBytes(preKeyData.bundle.signed_pre_key.public_key);
        
        const timestampBytes = new Uint8Array(8);
        new DataView(timestampBytes.buffer).setBigUint64(0, BigInt(preKeyData.bundle.signed_pre_key.timestamp), false);
        
        const signaturePayload = new Uint8Array(
            keyIdBytes.length + publicKeyBytes.length + timestampBytes.length
        );
        signaturePayload.set(keyIdBytes);
        signaturePayload.set(publicKeyBytes, keyIdBytes.length);
        signaturePayload.set(timestampBytes, keyIdBytes.length + publicKeyBytes.length);
        
        const signatureBytes = cryptoUtils.hexToBytes(preKeyData.bundle.signed_pre_key.signature);
        const signingPublicKey = cryptoUtils.hexToBytes(preKeyData.bundle.signing_public_key);
        
        const isValid = ed25519.verify(signatureBytes, signaturePayload, signingPublicKey);

        if (isValid) {
            results.passed++;
            console.log('✓ Generated signed pre-key has valid signature');
        } else {
            results.failed++;
            results.errors.push('Generated signature is invalid');
        }

        // Test with tampered data
        const tamperedPayload = new Uint8Array(signaturePayload);
        tamperedPayload[0] ^= 0xFF; // Flip bits

        const isTamperedValid = ed25519.verify(signatureBytes, tamperedPayload, signingPublicKey);
        if (!isTamperedValid) {
            results.passed++;
            console.log('✓ Tampered payload correctly rejected');
        } else {
            results.failed++;
            results.errors.push('Tampered payload was incorrectly accepted');
        }

        // Test with wrong public key
        const wrongKey = ed25519.getPublicKey(ed25519.utils.randomPrivateKey());
        const isWrongKeyValid = ed25519.verify(signatureBytes, signaturePayload, wrongKey);
        if (!isWrongKeyValid) {
            results.passed++;
            console.log('✓ Wrong public key correctly rejected');
        } else {
            results.failed++;
            results.errors.push('Wrong public key was incorrectly accepted');
        }

    } catch (error) {
        results.failed++;
        results.errors.push(`Test error: ${error.message}`);
        console.error('✗ Test error:', error);
    }

    return results;
}