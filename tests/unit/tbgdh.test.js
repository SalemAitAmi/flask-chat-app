import { describe, it, expect } from 'vitest';
import { TBGDHTree, TBGDHGroupManager, NodeType } from '@crypto/tbgdh.js';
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
});

describe('TBGDH Message Encryption', () => {
  it('should encrypt and decrypt group messages', async () => {
    const members = ['alice', 'bob', 'charlie'].map(generateTestMember);
    const manager = new TBGDHGroupManager();
    await manager.createGroup('enc', members, 'alice', { publicKey: members[0].publicKey, privateKey: members[0].privateKey });

    const enc = manager.encryptGroupMessage('enc', 'Hello group!', 1);
    expect(enc.algorithm).toBe('ChaCha20-Poly1305-TBGDH');
    const dec = manager.decryptGroupMessage(enc);
    expect(dec).toBe('Hello group!');
  });

  it('should handle multiple messages with different counters', async () => {
    const members = ['a', 'b'].map(generateTestMember);
    const manager = new TBGDHGroupManager();
    await manager.createGroup('multi', members, 'a', { publicKey: members[0].publicKey, privateKey: members[0].privateKey });

    ['First', 'Second', 'Third'].forEach((msg, i) => {
      const enc = manager.encryptGroupMessage('multi', msg, i + 10);
      expect(manager.decryptGroupMessage(enc)).toBe(msg);
    });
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
});

describe('GroupChatCrypto Integration', () => {
  it('should initialize and encrypt/decrypt via GroupChatCrypto', async () => {
    const gc = new GroupChatCrypto();
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const result = await gc.initializeGroup('int', [alice, bob], { publicKey: alice.publicKey, privateKey: alice.privateKey });
    expect(result.success).toBe(true);
    expect(gc.hasGroupSecret('int')).toBe(true);

    const enc = gc.encryptMessage('int', 'Test');
    expect(gc.decryptMessage('int', enc)).toBe('Test');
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
    await m1.createGroup('cross', [alice, bob], 'alice', { publicKey: alice.publicKey, privateKey: alice.privateKey });
    const m2 = new TBGDHGroupManager();
    await m2.createGroup('cross', [alice, bob], 'bob', { publicKey: bob.publicKey, privateKey: bob.privateKey });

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

    // Bob comes online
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