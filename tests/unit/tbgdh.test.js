import { describe, it, expect } from 'vitest';
import { TBGDHTree, TBGDHGroupManager, NodeType, ProxyBranchData } from '@crypto/tbgdh.js';
import { GroupChatCrypto } from '@crypto/group.js';
import { generateTestMember, generateProperPreKeyBundle } from '../helpers/test-utils.js';
import { bytesToHex } from '@noble/hashes/utils';
import { x25519 } from '@noble/curves/ed25519';

describe('TBGDH Tree Construction', () => {
  it('should build 2-member tree with group secret', () => {
    const m1 = generateTestMember('alice');
    const m2 = generateTestMember('bob');
    const tree = new TBGDHTree('g1');
    tree.buildTree([m1, m2], 'alice');
    expect(tree.leaves.size).toBe(2);
    expect(tree.root).toBeTruthy();
    expect(tree.root.isInternal()).toBe(true);
    expect(tree.getGroupSecret()).toBeTruthy();
  });

  it('should build 4-member tree with group secret', () => {
    const members = ['a', 'b', 'c', 'd'].map(generateTestMember);
    const tree = new TBGDHTree('g2');
    tree.buildTree(members, 'a');
    expect(tree.leaves.size).toBe(4);
    expect(tree.getGroupSecret()).toBeTruthy();
  });

  it('should throw on empty members', () => {
    const tree = new TBGDHTree('empty');
    expect(() => tree.buildTree([], 'x')).toThrow('no members');
  });

  it('should handle single member tree', () => {
    const alice = generateTestMember('alice');
    const tree = new TBGDHTree('single');
    tree.buildTree([alice], 'alice');
    expect(tree.leaves.size).toBe(1);
    expect(tree.root).toBeTruthy();
  });
});

describe('TBGDH DH Key Computation', () => {
  it('should verify DH symmetry', () => {
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const dh1 = x25519.getSharedSecret(alice.privateKey, bob.publicKey);
    const dh2 = x25519.getSharedSecret(bob.privateKey, alice.publicKey);
    expect(bytesToHex(dh1)).toBe(bytesToHex(dh2));
  });

  it('should compute correct root private key', () => {
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const tree = new TBGDHTree('dh');
    tree.buildTree([alice, bob], 'alice');
    const dh = x25519.getSharedSecret(alice.privateKey, bob.publicKey);
    expect(bytesToHex(tree.root.privateKey)).toBe(bytesToHex(dh));
  });
});

describe('TBGDH Proxy Branches', () => {
  it('should create and verify proxy branch', async () => {
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const bobPreKey = generateProperPreKeyBundle(bob);
    const bobPublicOnly = { id: 'bob', publicKey: bob.publicKey, privateKey: null };
    const tree = new TBGDHTree('proxy');
    tree.buildTree([alice, bobPublicOnly], 'alice');

    await tree.createProxyBranch('bob', bobPreKey.bundle, alice.privateKey);
    expect(tree.proxyBranches.has('bob')).toBe(true);
    expect(tree.getGroupSecret()).toBeTruthy();

    const proxy = tree.proxyBranches.get('bob');
    const branchKey = tree.verifyAndIntegrateProxy(proxy, {
      identityPrivate: bob.privateKey,
      signedPreKeyPrivate: bobPreKey.privateKeys.signedPreKey,
      oneTimePreKeyPrivate: bobPreKey.privateKeys.oneTimePreKey
    });
    expect(branchKey.length).toBe(32);
  });

  it('should fail verification with wrong identity key', async () => {
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const wrong = generateTestMember('wrong');
    const bobPreKey = generateProperPreKeyBundle(bob);
    const tree = new TBGDHTree('proxy-fail');
    tree.buildTree([alice, { id: 'bob', publicKey: bob.publicKey, privateKey: null }], 'alice');

    await tree.createProxyBranch('bob', bobPreKey.bundle, alice.privateKey);
    const proxy = tree.proxyBranches.get('bob');

    expect(() => tree.verifyAndIntegrateProxy(proxy, {
      identityPrivate: wrong.privateKey,
      signedPreKeyPrivate: bobPreKey.privateKeys.signedPreKey,
      oneTimePreKeyPrivate: bobPreKey.privateKeys.oneTimePreKey
    })).toThrow('authentication tag mismatch');
  });

  it('should fail verification with wrong signed pre-key', async () => {
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const wrong = generateTestMember('wrong');
    const bobPreKey = generateProperPreKeyBundle(bob);
    const tree = new TBGDHTree('proxy-fail2');
    tree.buildTree([alice, { id: 'bob', publicKey: bob.publicKey, privateKey: null }], 'alice');

    await tree.createProxyBranch('bob', bobPreKey.bundle, alice.privateKey);
    const proxy = tree.proxyBranches.get('bob');

    expect(() => tree.verifyAndIntegrateProxy(proxy, {
      identityPrivate: bob.privateKey,
      signedPreKeyPrivate: wrong.privateKey,
      oneTimePreKeyPrivate: bobPreKey.privateKeys.oneTimePreKey
    })).toThrow('authentication tag mismatch');
  });

  it('should handle proxy with serialized/deserialized data', async () => {
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const bobPreKey = generateProperPreKeyBundle(bob);
    const tree = new TBGDHTree('proxy-serial');
    tree.buildTree([alice, { id: 'bob', publicKey: bob.publicKey, privateKey: null }], 'alice');

    await tree.createProxyBranch('bob', bobPreKey.bundle, alice.privateKey);
    const proxy = tree.proxyBranches.get('bob');

    // Simulate serialization round-trip (as happens with server storage)
    const serialized = proxy.serialize();
    const deserialized = ProxyBranchData.deserialize(serialized);

    // This should work after deserialization (tests the Uint8Array conversion fix)
    const branchKey = tree.verifyAndIntegrateProxy(deserialized, {
      identityPrivate: bob.privateKey,
      signedPreKeyPrivate: bobPreKey.privateKeys.signedPreKey,
      oneTimePreKeyPrivate: bobPreKey.privateKeys.oneTimePreKey
    });
    expect(branchKey.length).toBe(32);
  });

  it('should handle proxy without one-time pre-key', async () => {
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const bobPreKey = generateProperPreKeyBundle(bob);
    // Remove one-time pre-keys from bundle
    const bundleNoOTK = { ...bobPreKey.bundle, one_time_pre_keys: [] };

    const tree = new TBGDHTree('proxy-no-otk');
    tree.buildTree([alice, { id: 'bob', publicKey: bob.publicKey, privateKey: null }], 'alice');

    await tree.createProxyBranch('bob', bundleNoOTK, alice.privateKey);
    const proxy = tree.proxyBranches.get('bob');

    const branchKey = tree.verifyAndIntegrateProxy(proxy, {
      identityPrivate: bob.privateKey,
      signedPreKeyPrivate: bobPreKey.privateKeys.signedPreKey,
      oneTimePreKeyPrivate: null
    });
    expect(branchKey.length).toBe(32);
  });
  it('should throw error when signed pre-key is required but missing', async () => {
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const bobPreKey = generateProperPreKeyBundle(bob);
    const tree = new TBGDHTree('proxy-no-spk');
    tree.buildTree([alice, { id: 'bob', publicKey: bob.publicKey, privateKey: null }], 'alice');

    await tree.createProxyBranch('bob', bobPreKey.bundle, alice.privateKey);
    const proxy = tree.proxyBranches.get('bob');

    // Proxy was created with signed pre-key, so verification requires it
    expect(proxy.usedSignedPreKeyId).toBe(bobPreKey.bundle.signed_pre_key.key_id);

    expect(() => tree.verifyAndIntegrateProxy(proxy, {
      identityPrivate: bob.privateKey,
      signedPreKeyPrivate: null, // Missing!
      oneTimePreKeyPrivate: bobPreKey.privateKeys.oneTimePreKey
    })).toThrow('Signed pre-key private key is required');
  });

  it('should throw error when one-time pre-key is required but missing', async () => {
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const bobPreKey = generateProperPreKeyBundle(bob);
    const tree = new TBGDHTree('proxy-no-otk');
    tree.buildTree([alice, { id: 'bob', publicKey: bob.publicKey, privateKey: null }], 'alice');

    await tree.createProxyBranch('bob', bobPreKey.bundle, alice.privateKey);
    const proxy = tree.proxyBranches.get('bob');

    // Proxy was created with one-time pre-key, so verification requires it
    expect(proxy.usedPreKeyId).toBe(bobPreKey.bundle.one_time_pre_keys[0].key_id);

    expect(() => tree.verifyAndIntegrateProxy(proxy, {
      identityPrivate: bob.privateKey,
      signedPreKeyPrivate: bobPreKey.privateKeys.signedPreKey,
      oneTimePreKeyPrivate: null // Missing!
    })).toThrow('One-time pre-key private key is required');
  });

  it('should throw error when identity key is missing', async () => {
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const bobPreKey = generateProperPreKeyBundle(bob);
    const tree = new TBGDHTree('proxy-no-id');
    tree.buildTree([alice, { id: 'bob', publicKey: bob.publicKey, privateKey: null }], 'alice');

    await tree.createProxyBranch('bob', bobPreKey.bundle, alice.privateKey);
    const proxy = tree.proxyBranches.get('bob');

    expect(() => tree.verifyAndIntegrateProxy(proxy, {
      identityPrivate: null, // Missing!
      signedPreKeyPrivate: bobPreKey.privateKeys.signedPreKey,
      oneTimePreKeyPrivate: bobPreKey.privateKeys.oneTimePreKey
    })).toThrow('Identity private key is required');
  });

  it('should work when no signed pre-key was used in proxy creation', async () => {
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    
    // Bundle without signed pre-key
    const bundleNoSigned = {
      identity_key: bytesToHex(bob.publicKey),
      signed_pre_key: null,
      one_time_pre_keys: []
    };

    const tree = new TBGDHTree('proxy-no-spk-used');
    tree.buildTree([alice, { id: 'bob', publicKey: bob.publicKey, privateKey: null }], 'alice');

    await tree.createProxyBranch('bob', bundleNoSigned, alice.privateKey);
    const proxy = tree.proxyBranches.get('bob');

    expect(proxy.usedSignedPreKeyId).toBeNull();

    // Should work without signed pre-key since none was used
    const branchKey = tree.verifyAndIntegrateProxy(proxy, {
      identityPrivate: bob.privateKey,
      signedPreKeyPrivate: null,
      oneTimePreKeyPrivate: null
    });
    expect(branchKey.length).toBe(32);
  });
});

describe('TBGDH Member Operations', () => {
  it('should add and remove members', () => {
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const tree = new TBGDHTree('ops');
    tree.buildTree([alice, bob], 'alice');
    expect(tree.getGroupSecret()).toBeTruthy();

    const charlie = generateTestMember('charlie');
    const v1 = tree.version;
    tree.addMember(charlie);
    expect(tree.leaves.size).toBe(3);
    expect(tree.version).toBeGreaterThan(v1);
    expect(tree.getGroupSecret()).toBeTruthy();

    tree.removeMember('bob');
    expect(tree.leaves.size).toBe(2);
    expect(tree.leaves.has('bob')).toBe(false);
    expect(tree.getGroupSecret()).toBeTruthy();
  });

  it('should throw on duplicate member add', () => {
    const alice = generateTestMember('alice');
    const tree = new TBGDHTree('dup');
    tree.buildTree([alice], 'alice');
    expect(() => tree.addMember(alice)).toThrow('already in tree');
  });

  it('should throw on remove non-existent member', () => {
    const alice = generateTestMember('alice');
    const tree = new TBGDHTree('noexist');
    tree.buildTree([alice], 'alice');
    expect(() => tree.removeMember('bob')).toThrow('not in tree');
  });
});

describe('TBGDH Message Encryption', () => {
  it('should encrypt and decrypt group messages', async () => {
    const members = ['alice', 'bob', 'charlie'].map(generateTestMember);
    const manager = new TBGDHGroupManager();
    await manager.createGroup('enc', members, 'alice', {
      publicKey: members[0].publicKey, privateKey: members[0].privateKey
    });

    const enc = manager.encryptGroupMessage('enc', 'Hello group!', 1);
    expect(enc.algorithm).toBe('ChaCha20-Poly1305-TBGDH');
    expect(manager.decryptGroupMessage(enc)).toBe('Hello group!');
  });

  it('should handle multiple messages with different counters', async () => {
    const members = ['a', 'b'].map(generateTestMember);
    const manager = new TBGDHGroupManager();
    await manager.createGroup('multi', members, 'a', {
      publicKey: members[0].publicKey, privateKey: members[0].privateKey
    });

    ['First', 'Second', 'Third'].forEach((msg, i) => {
      const enc = manager.encryptGroupMessage('multi', msg, i + 10);
      expect(manager.decryptGroupMessage(enc)).toBe(msg);
    });
  });

  it('should throw on encrypt without group secret', () => {
    const manager = new TBGDHGroupManager();
    expect(() => manager.encryptGroupMessage('none', 'x', 0)).toThrow('not found');
  });

  it('should throw on decrypt unknown group', () => {
    const manager = new TBGDHGroupManager();
    expect(() => manager.decryptGroupMessage({ groupId: 'x' })).toThrow('not found');
  });
});

describe('TBGDH Tree Serialization', () => {
  it('should serialize and deserialize preserving structure', () => {
    const members = ['a', 'b', 'c'].map(generateTestMember);
    const tree = new TBGDHTree('serial');
    tree.buildTree(members, 'a');

    const serialized = tree.serialize(true);
    const deserialized = TBGDHTree.deserialize(serialized);
    expect(deserialized.leaves.size).toBe(3);
    expect(deserialized.version).toBe(tree.version);
    expect(deserialized.getGroupSecret()).toBeTruthy();
  });

  it('should not have group secret without private keys', () => {
    const members = ['a', 'b'].map(generateTestMember);
    const tree = new TBGDHTree('nopk');
    tree.buildTree(members, 'a');
    const des = TBGDHTree.deserialize(tree.serialize(false));
    expect(des.getGroupSecret()).toBeNull();
  });

  it('should preserve proxy branches through serialization', async () => {
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const bobPreKey = generateProperPreKeyBundle(bob);
    const tree = new TBGDHTree('proxy-ser');
    tree.buildTree([alice, { id: 'bob', publicKey: bob.publicKey, privateKey: null }], 'alice');
    await tree.createProxyBranch('bob', bobPreKey.bundle, alice.privateKey);

    const serialized = tree.serialize(true);
    expect(serialized.proxyBranches).toBeTruthy();
    expect(serialized.proxyBranches['bob']).toBeTruthy();

    const deserialized = TBGDHTree.deserialize(serialized);
    expect(deserialized.proxyBranches.has('bob')).toBe(true);
  });
});

describe('GroupChatCrypto Integration', () => {
  it('should initialize and encrypt/decrypt via GroupChatCrypto', async () => {
    const gc = new GroupChatCrypto();
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const result = await gc.initializeGroup('int', [alice, bob], {
      publicKey: alice.publicKey, privateKey: alice.privateKey
    });
    expect(result.success).toBe(true);
    expect(gc.hasGroupSecret('int')).toBe(true);

    const enc = gc.encryptMessage('int', 'Test');
    expect(gc.decryptMessage('int', enc)).toBe('Test');
  });

  it('should report no group secret for unknown group', () => {
    const gc = new GroupChatCrypto();
    expect(gc.hasGroupSecret('unknown')).toBe(false);
  });

  it('should return null summary for unknown group', () => {
    const gc = new GroupChatCrypto();
    expect(gc.getGroupSummary('unknown')).toBeNull();
  });
});

describe('TBGDH Group Secret Consistency', () => {
  it('should compute same secret from all member perspectives', () => {
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const charlie = generateTestMember('charlie');

    const t1 = new TBGDHTree('con');
    t1.buildTree([alice, bob, charlie], 'alice');
    const t2 = new TBGDHTree('con');
    t2.buildTree([alice, bob, charlie], 'bob');
    const t3 = new TBGDHTree('con');
    t3.buildTree([alice, bob, charlie], 'charlie');

    expect(bytesToHex(t1.getGroupSecret())).toBe(bytesToHex(t2.getGroupSecret()));
    expect(bytesToHex(t2.getGroupSecret())).toBe(bytesToHex(t3.getGroupSecret()));
  });

  it('should allow cross-member decryption', async () => {
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const m1 = new TBGDHGroupManager();
    await m1.createGroup('cross', [alice, bob], 'alice', {
      publicKey: alice.publicKey, privateKey: alice.privateKey
    });
    const m2 = new TBGDHGroupManager();
    await m2.createGroup('cross', [alice, bob], 'bob', {
      publicKey: bob.publicKey, privateKey: bob.privateKey
    });

    const enc = m1.encryptGroupMessage('cross', 'FromAlice', 1);
    expect(m2.decryptGroupMessage(enc)).toBe('FromAlice');
  });
});

describe('TBGDH Offline Members', () => {
  it('should handle group creation with offline members', async () => {
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const bobPreKey = generateProperPreKeyBundle(bob);

    const members = [alice, { id: 'bob', publicKey: bob.publicKey, privateKey: null }];
    const tree = new TBGDHTree('offline');
    tree.buildTree(members, 'alice');
    await tree.createProxyBranch('bob', bobPreKey.bundle, alice.privateKey);

    expect(tree.getGroupSecret()).toBeTruthy();

    const manager = new TBGDHGroupManager();
    manager.trees.set('offline', tree);
    const enc = manager.encryptGroupMessage('offline', 'Hello offline Bob!', 1);
    expect(enc.ciphertext).toBeTruthy();
  });

  it('should allow offline member to join and decrypt', async () => {
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const bobPreKey = generateProperPreKeyBundle(bob);

    const tree = new TBGDHTree('rejoin');
    tree.buildTree([alice, { id: 'bob', publicKey: bob.publicKey, privateKey: null }], 'alice');
    await tree.createProxyBranch('bob', bobPreKey.bundle, alice.privateKey);

    const aliceManager = new TBGDHGroupManager();
    aliceManager.trees.set('rejoin', tree);
    const enc = aliceManager.encryptGroupMessage('rejoin', 'Hi Bob', 1);

    // Bob comes online — serialize with private keys for full state transfer
    const treeState = tree.serialize(true);
    const bobTree = TBGDHTree.deserialize(treeState);
    const proxy = tree.proxyBranches.get('bob');
    const branchKey = bobTree.verifyAndIntegrateProxy(proxy, {
      identityPrivate: bob.privateKey,
      signedPreKeyPrivate: bobPreKey.privateKeys.signedPreKey,
      oneTimePreKeyPrivate: bobPreKey.privateKeys.oneTimePreKey
    });
    const bobLeaf = bobTree.leaves.get('bob');
    bobLeaf.privateKey = branchKey;
    bobLeaf.type = NodeType.LEAF;
    bobTree._recomputePathToRoot(bobLeaf);

    expect(bobTree.getGroupSecret()).toBeTruthy();
    const bobManager = new TBGDHGroupManager();
    bobManager.trees.set('rejoin', bobTree);
    expect(bobManager.decryptGroupMessage(enc)).toBe('Hi Bob');
  });

  it('should handle processUpdate with proxy verification', async () => {
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const bobPreKey = generateProperPreKeyBundle(bob);

    const tree = new TBGDHTree('update');
    tree.buildTree([alice, { id: 'bob', publicKey: bob.publicKey, privateKey: null }], 'alice');
    await tree.createProxyBranch('bob', bobPreKey.bundle, alice.privateKey);

    const treeState = { tree: tree.serialize(true) };
    const bobManager = new TBGDHGroupManager();

    const resultTree = bobManager.processUpdate('update', treeState, {
      memberId: 'bob',
      identityPrivate: bob.privateKey,
      signedPreKeyPrivate: bobPreKey.privateKeys.signedPreKey,
      oneTimePreKeyPrivate: bobPreKey.privateKeys.oneTimePreKey
    });

    expect(resultTree.getGroupSecret()).toBeTruthy();
    expect(resultTree.proxyBranches.has('bob')).toBe(false);
  });

  it('should throw processUpdate with missing signed pre-key', async () => {
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const bobPreKey = generateProperPreKeyBundle(bob);

    const tree = new TBGDHTree('miss');
    tree.buildTree([alice, { id: 'bob', publicKey: bob.publicKey, privateKey: null }], 'alice');
    await tree.createProxyBranch('bob', bobPreKey.bundle, alice.privateKey);

    const treeState = { tree: tree.serialize(true) };
    const manager = new TBGDHGroupManager();

    expect(() => manager.processUpdate('miss', treeState, {
      memberId: 'bob',
      identityPrivate: bob.privateKey,
      signedPreKeyPrivate: null,
      oneTimePreKeyPrivate: bobPreKey.privateKeys.oneTimePreKey
    })).toThrow('missing signed pre-key');
  });
});

describe('TBGDH Large Group with Proxies', () => {
  it('should handle 5 members with 4 offline', async () => {
    const alice = generateTestMember('alice');
    const members = [alice];
    const preKeyBundles = new Map();

    for (let i = 0; i < 4; i++) {
      const member = generateTestMember(`m${i}`);
      const preKey = generateProperPreKeyBundle(member);
      members.push({ id: `m${i}`, publicKey: member.publicKey, privateKey: null });
      preKeyBundles.set(`m${i}`, preKey);
    }

    const tree = new TBGDHTree('large');
    tree.buildTree(members, 'alice');
    for (const [id, pk] of preKeyBundles) {
      await tree.createProxyBranch(id, pk.bundle, alice.privateKey);
    }

    expect(tree.getGroupSecret()).toBeTruthy();
    const manager = new TBGDHGroupManager();
    manager.trees.set('large', tree);
    const enc = manager.encryptGroupMessage('large', 'Hello all!', 1);
    expect(manager.decryptGroupMessage(enc)).toBe('Hello all!');
  });
});

describe('TBGDH Synchronization Protocol', () => {
  it('should initialize sync manager', () => {
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const tree = new TBGDHTree('sync1');
    tree.buildTree([alice, bob], 'alice');

    const syncManager = tree.initializeSyncManager('alice', alice.privateKey);
    expect(syncManager).toBeTruthy();
    expect(syncManager.syncChannels.size).toBe(1);
    expect(tree.getSyncStatus().initialized).toBe(true);
  });

  it('should compute local branches and create sync messages', async () => {
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const bobPreKey = generateProperPreKeyBundle(bob);
    const charlie = generateTestMember('charlie');
    const charliePreKey = generateProperPreKeyBundle(charlie);

    const tree = new TBGDHTree('sync2');
    tree.buildTree([
      alice,
      { id: 'bob', publicKey: bob.publicKey, privateKey: null },
      { id: 'charlie', publicKey: charlie.publicKey, privateKey: null }
    ], 'alice');

    await tree.createProxyBranch('bob', bobPreKey.bundle, alice.privateKey);
    await tree.createProxyBranch('charlie', charliePreKey.bundle, alice.privateKey);

    tree.initializeSyncManager('alice', alice.privateKey);
    const computed = tree.computeLocalBranches('alice');
    expect(tree.getGroupSecret()).toBeTruthy();
    expect(Array.isArray(tree.createSyncMessages(computed))).toBe(true);
  });

  it('should track pending and resolved branches', async () => {
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const bobPreKey = generateProperPreKeyBundle(bob);

    const tree = new TBGDHTree('sync3');
    tree.buildTree([alice, { id: 'bob', publicKey: bob.publicKey, privateKey: null }], 'alice');
    await tree.createProxyBranch('bob', bobPreKey.bundle, alice.privateKey);
    tree.initializeSyncManager('alice', alice.privateKey);

    const status = tree.getSyncStatus();
    expect(status.initialized).toBe(true);
  });

  it('should handle member coming online', async () => {
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const bobPreKey = generateProperPreKeyBundle(bob);

    const tree = new TBGDHTree('sync4');
    tree.buildTree([alice, { id: 'bob', publicKey: bob.publicKey, privateKey: null }], 'alice');
    await tree.createProxyBranch('bob', bobPreKey.bundle, alice.privateKey);

    const branchKey = tree.verifyAndIntegrateProxy(tree.proxyBranches.get('bob'), {
      identityPrivate: bob.privateKey,
      signedPreKeyPrivate: bobPreKey.privateKeys.signedPreKey,
      oneTimePreKeyPrivate: bobPreKey.privateKeys.oneTimePreKey
    });

    tree.handleMemberOnline('bob', branchKey);

    const bobLeaf = tree.leaves.get('bob');
    expect(bobLeaf.isLeaf()).toBe(true);
    expect(bobLeaf.hasPrivateKey()).toBe(true);
    expect(tree.proxyBranches.has('bob')).toBe(false);
    expect(tree.getGroupSecret()).toBeTruthy();
  });

  it('should get computability for member', () => {
    const members = ['alice', 'bob', 'charlie'].map(generateTestMember);
    const tree = new TBGDHTree('comp1');
    tree.buildTree(members, 'alice');

    const computability = tree.getComputabilityForMember('alice');
    expect(computability.length).toBeGreaterThan(0);
    expect(computability.some(c => c.canCompute)).toBe(true);
  });

  it('should return empty computability for unknown member', () => {
    const tree = new TBGDHTree('comp2');
    tree.buildTree([generateTestMember('alice')], 'alice');
    expect(tree.getComputabilityForMember('unknown')).toEqual([]);
  });

  it('should use sync manager via group manager', async () => {
    const manager = new TBGDHGroupManager();
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');

    await manager.createGroup('mgr1', [alice, bob], 'alice', {
      publicKey: alice.publicKey, privateKey: alice.privateKey
    });

    expect(manager.initializeSync('mgr1', 'alice', alice.privateKey)).toBeTruthy();
    const result = manager.computeAndPropagateBranches('mgr1', 'alice');
    expect(result.hasGroupSecret).toBe(true);
    expect(result.treeSummary).toBeTruthy();
  });

  it('should get sync status via manager', async () => {
    const manager = new TBGDHGroupManager();
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');

    await manager.createGroup('status1', [alice, bob], 'alice', {
      publicKey: alice.publicKey, privateKey: alice.privateKey
    });

    manager.initializeSync('status1', 'alice', alice.privateKey);
    const status = manager.getSyncStatus('status1');
    expect(status.groupFound).toBe(true);
    expect(status.syncStatus.initialized).toBe(true);
  });

  it('should return not-found for unknown group sync status', () => {
    const manager = new TBGDHGroupManager();
    expect(manager.getSyncStatus('unknown').groupFound).toBe(false);
  });

  it('should return null for sync init on unknown group', () => {
    const manager = new TBGDHGroupManager();
    expect(manager.initializeSync('unknown', 'x', new Uint8Array(32))).toBeNull();
  });
});