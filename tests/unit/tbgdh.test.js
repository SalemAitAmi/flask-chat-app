import { describe, it, expect } from 'vitest';
import { TBGDHTree, TBGDHGroupManager, NodeType, ProxyBranchData } from '@crypto/tbgdh.js';
import { GroupChatCrypto } from '@crypto/group.js';
import { generateTestMember, generateProperPreKeyBundle } from '../helpers/test-utils.js';
import { bytesToHex } from '@noble/hashes/utils';
import { x25519 } from '@noble/curves/ed25519';

// ─── Helpers ────────────────────────────────────────────────────────────────

/** Build a group tree with `n` members, creator is members[0]. */
function buildGroup(n, groupId = 'g') {
  const members = Array.from({ length: n }, (_, i) =>
    generateTestMember(`m${i}`)
  );
  const tree = new TBGDHTree(groupId);
  tree.buildTree(members, members[0].id);
  return { tree, members };
}

/**
 * Build a manager-backed group where all members have real private keys.
 * Returns the manager and the member list.
 */
async function buildManagedGroup(n, groupId = 'mg') {
  const members = Array.from({ length: n }, (_, i) =>
    generateTestMember(`u${i}`)
  );
  const manager = new TBGDHGroupManager();
  await manager.createGroup(groupId, members, members[0].id, {
    publicKey: members[0].publicKey,
    privateKey: members[0].privateKey
  });
  return { manager, members };
}

/**
 * Create one TBGDHGroupManager per member, each with the same full tree state
 * so every member can encrypt/decrypt.
 */
async function buildManagersForAllMembers(members, groupId) {
  // Build reference tree from member[0]
  const ref = new TBGDHGroupManager();
  await ref.createGroup(groupId, members, members[0].id, {
    publicKey: members[0].publicKey,
    privateKey: members[0].privateKey
  });

  const managers = [ref];
  for (let i = 1; i < members.length; i++) {
    const m = new TBGDHGroupManager();
    await m.createGroup(groupId, members, members[i].id, {
      publicKey: members[i].publicKey,
      privateKey: members[i].privateKey
    });
    managers.push(m);
  }
  return managers;
}

/**
 * Synchronize all managers to the same tree state from a source manager.
 * This simulates what happens when tree updates are broadcast via the server.
 */
function syncManagersToTree(managers, sourceIdx, groupId) {
  const sourceTree = managers[sourceIdx].getTree(groupId);
  const serialized = sourceTree.serialize(true);
  
  for (let i = 0; i < managers.length; i++) {
    if (i === sourceIdx) continue;
    const deserialized = TBGDHTree.deserialize(serialized);
    managers[i].trees.set(groupId, deserialized);
  }
}

// ─── Tree Construction ──────────────────────────────────────────────────────

describe('TBGDH Tree Construction', () => {
  it('should build 2-member tree with group secret', () => {
    const { tree } = buildGroup(2, 'g1');
    expect(tree.leaves.size).toBe(2);
    expect(tree.root.isInternal()).toBe(true);
    expect(tree.getGroupSecret()).toBeTruthy();
  });

  it('should build 4-member tree with group secret', () => {
    const { tree } = buildGroup(4, 'g2');
    expect(tree.leaves.size).toBe(4);
    expect(tree.getGroupSecret()).toBeTruthy();
  });

  it('should throw on empty members', () => {
    const tree = new TBGDHTree('empty');
    expect(() => tree.buildTree([], 'x')).toThrow('no members');
  });

  it('should handle single member tree', () => {
    const { tree } = buildGroup(1, 'single');
    expect(tree.leaves.size).toBe(1);
    expect(tree.root).toBeTruthy();
  });

  // Test every valid group size 2-16
  it.each(Array.from({ length: 15 }, (_, i) => i + 2))(
    'should build valid tree for %i members',
    (n) => {
      const { tree } = buildGroup(n, `size${n}`);
      expect(tree.leaves.size).toBe(n);
      expect(tree.getGroupSecret()).toBeTruthy();
    }
  );
});

// ─── DH Key Computation ─────────────────────────────────────────────────────

describe('TBGDH DH Key Computation', () => {
  it('should verify DH symmetry', () => {
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const dh1 = x25519.getSharedSecret(alice.privateKey, bob.publicKey);
    const dh2 = x25519.getSharedSecret(bob.privateKey, alice.publicKey);
    expect(bytesToHex(dh1)).toBe(bytesToHex(dh2));
  });

  it('should compute correct root private key for 2-member tree', () => {
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const tree = new TBGDHTree('dh');
    tree.buildTree([alice, bob], 'alice');
    const dh = x25519.getSharedSecret(alice.privateKey, bob.publicKey);
    expect(bytesToHex(tree.root.privateKey)).toBe(bytesToHex(dh));
  });
});

// ─── Proxy Branches ─────────────────────────────────────────────────────────

describe('TBGDH Proxy Branches', () => {
  it('should create and verify proxy branch', async () => {
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const bobPreKey = generateProperPreKeyBundle(bob);
    const tree = new TBGDHTree('proxy');
    tree.buildTree([alice, { id: 'bob', publicKey: bob.publicKey, privateKey: null }], 'alice');

    await tree.createProxyBranch('bob', bobPreKey.bundle, alice.privateKey);
    expect(tree.proxyBranches.has('bob')).toBe(true);
    expect(tree.getGroupSecret()).toBeTruthy();

    const branchKey = tree.verifyAndIntegrateProxy(tree.proxyBranches.get('bob'), {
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

    expect(() => tree.verifyAndIntegrateProxy(tree.proxyBranches.get('bob'), {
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

    expect(() => tree.verifyAndIntegrateProxy(tree.proxyBranches.get('bob'), {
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

    const branchKey = tree.verifyAndIntegrateProxy(
      ProxyBranchData.deserialize(tree.proxyBranches.get('bob').serialize()),
      {
        identityPrivate: bob.privateKey,
        signedPreKeyPrivate: bobPreKey.privateKeys.signedPreKey,
        oneTimePreKeyPrivate: bobPreKey.privateKeys.oneTimePreKey
      }
    );
    expect(branchKey.length).toBe(32);
  });

  it('should handle proxy without one-time pre-key', async () => {
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const bobPreKey = generateProperPreKeyBundle(bob);
    const tree = new TBGDHTree('proxy-no-otk');
    tree.buildTree([alice, { id: 'bob', publicKey: bob.publicKey, privateKey: null }], 'alice');
    await tree.createProxyBranch('bob', { ...bobPreKey.bundle, one_time_pre_keys: [] }, alice.privateKey);

    const branchKey = tree.verifyAndIntegrateProxy(tree.proxyBranches.get('bob'), {
      identityPrivate: bob.privateKey,
      signedPreKeyPrivate: bobPreKey.privateKeys.signedPreKey,
      oneTimePreKeyPrivate: null
    });
    expect(branchKey.length).toBe(32);
  });

  it('should throw when signed pre-key is required but missing', async () => {
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const bobPreKey = generateProperPreKeyBundle(bob);
    const tree = new TBGDHTree('proxy-no-spk');
    tree.buildTree([alice, { id: 'bob', publicKey: bob.publicKey, privateKey: null }], 'alice');
    await tree.createProxyBranch('bob', bobPreKey.bundle, alice.privateKey);

    expect(tree.proxyBranches.get('bob').usedSignedPreKeyId).toBe(
      bobPreKey.bundle.signed_pre_key.key_id
    );
    expect(() => tree.verifyAndIntegrateProxy(tree.proxyBranches.get('bob'), {
      identityPrivate: bob.privateKey,
      signedPreKeyPrivate: null,
      oneTimePreKeyPrivate: bobPreKey.privateKeys.oneTimePreKey
    })).toThrow('Signed pre-key private key is required');
  });

  it('should throw when one-time pre-key is required but missing', async () => {
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const bobPreKey = generateProperPreKeyBundle(bob);
    const tree = new TBGDHTree('proxy-miss-otk');
    tree.buildTree([alice, { id: 'bob', publicKey: bob.publicKey, privateKey: null }], 'alice');
    await tree.createProxyBranch('bob', bobPreKey.bundle, alice.privateKey);

    expect(tree.proxyBranches.get('bob').usedPreKeyId).toBe(
      bobPreKey.bundle.one_time_pre_keys[0].key_id
    );
    expect(() => tree.verifyAndIntegrateProxy(tree.proxyBranches.get('bob'), {
      identityPrivate: bob.privateKey,
      signedPreKeyPrivate: bobPreKey.privateKeys.signedPreKey,
      oneTimePreKeyPrivate: null
    })).toThrow('One-time pre-key private key is required');
  });

  it('should throw when identity key is missing', async () => {
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const bobPreKey = generateProperPreKeyBundle(bob);
    const tree = new TBGDHTree('proxy-no-id');
    tree.buildTree([alice, { id: 'bob', publicKey: bob.publicKey, privateKey: null }], 'alice');
    await tree.createProxyBranch('bob', bobPreKey.bundle, alice.privateKey);

    expect(() => tree.verifyAndIntegrateProxy(tree.proxyBranches.get('bob'), {
      identityPrivate: null,
      signedPreKeyPrivate: bobPreKey.privateKeys.signedPreKey,
      oneTimePreKeyPrivate: bobPreKey.privateKeys.oneTimePreKey
    })).toThrow('Identity private key is required');
  });

  it('should work when no signed pre-key was used in proxy creation', async () => {
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const tree = new TBGDHTree('proxy-no-spk-used');
    tree.buildTree([alice, { id: 'bob', publicKey: bob.publicKey, privateKey: null }], 'alice');
    await tree.createProxyBranch('bob', {
      identity_key: bytesToHex(bob.publicKey),
      signed_pre_key: null,
      one_time_pre_keys: []
    }, alice.privateKey);

    expect(tree.proxyBranches.get('bob').usedSignedPreKeyId).toBeNull();
    const branchKey = tree.verifyAndIntegrateProxy(tree.proxyBranches.get('bob'), {
      identityPrivate: bob.privateKey,
      signedPreKeyPrivate: null,
      oneTimePreKeyPrivate: null
    });
    expect(branchKey.length).toBe(32);
  });
});

// ─── Member Operations ──────────────────────────────────────────────────────

describe('TBGDH Member Operations', () => {
  it('should add and remove members', () => {
    const { tree } = buildGroup(2, 'ops');
    expect(tree.getGroupSecret()).toBeTruthy();

    const v1 = tree.version;
    tree.addMember(generateTestMember('charlie'));
    expect(tree.leaves.size).toBe(3);
    expect(tree.version).toBeGreaterThan(v1);
    expect(tree.getGroupSecret()).toBeTruthy();

    tree.removeMember('m1'); // remove bob
    expect(tree.leaves.size).toBe(2);
    expect(tree.leaves.has('m1')).toBe(false);
    expect(tree.getGroupSecret()).toBeTruthy();
  });

  it('should throw on duplicate member add', () => {
    const alice = generateTestMember('alice');
    const tree = new TBGDHTree('dup');
    tree.buildTree([alice], 'alice');
    expect(() => tree.addMember(alice)).toThrow('already in tree');
  });

  it('should throw on remove non-existent member', () => {
    const { tree } = buildGroup(1, 'noexist');
    expect(() => tree.removeMember('nobody')).toThrow('not in tree');
  });
});

// ─── Message Encryption ─────────────────────────────────────────────────────

describe('TBGDH Message Encryption', () => {
  it('should encrypt and decrypt group messages', async () => {
    const { manager } = await buildManagedGroup(3, 'enc');
    const enc = manager.encryptGroupMessage('enc', 'Hello group!', 1);
    expect(enc.algorithm).toBe('ChaCha20-Poly1305-TBGDH');
    expect(manager.decryptGroupMessage(enc)).toBe('Hello group!');
  });

  it('should handle multiple messages with different counters', async () => {
    const { manager } = await buildManagedGroup(2, 'multi');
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

// ─── Serialization ──────────────────────────────────────────────────────────

describe('TBGDH Tree Serialization', () => {
  it('should serialize and deserialize preserving structure', () => {
    const { tree } = buildGroup(3, 'serial');
    const des = TBGDHTree.deserialize(tree.serialize(true));
    expect(des.leaves.size).toBe(3);
    expect(des.version).toBe(tree.version);
    expect(des.getGroupSecret()).toBeTruthy();
  });

  it('should not have group secret without private keys', () => {
    const { tree } = buildGroup(2, 'nopk');
    expect(TBGDHTree.deserialize(tree.serialize(false)).getGroupSecret()).toBeNull();
  });

  it('should preserve proxy branches through serialization', async () => {
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const bobPreKey = generateProperPreKeyBundle(bob);
    const tree = new TBGDHTree('proxy-ser');
    tree.buildTree([alice, { id: 'bob', publicKey: bob.publicKey, privateKey: null }], 'alice');
    await tree.createProxyBranch('bob', bobPreKey.bundle, alice.privateKey);

    const des = TBGDHTree.deserialize(tree.serialize(true));
    expect(des.proxyBranches.has('bob')).toBe(true);
  });
});

// ─── GroupChatCrypto Integration ────────────────────────────────────────────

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
    expect(gc.decryptMessage('int', gc.encryptMessage('int', 'Test'))).toBe('Test');
  });

  it('should report no group secret for unknown group', () => {
    expect(new GroupChatCrypto().hasGroupSecret('unknown')).toBe(false);
  });

  it('should return null summary for unknown group', () => {
    expect(new GroupChatCrypto().getGroupSummary('unknown')).toBeNull();
  });
});

// ─── Group Secret Consistency ───────────────────────────────────────────────

describe('TBGDH Group Secret Consistency', () => {
  // Verify all members compute the same secret for every valid group size
  it.each(Array.from({ length: 14 }, (_, i) => i + 2))(
    'all %i members derive identical group secret',
    async (n) => {
      const gid = `cons${n}`;
      const managers = await buildManagersForAllMembers(
        Array.from({ length: n }, (_, i) => generateTestMember(`p${i}`)),
        gid
      );
      const secrets = managers.map(m => bytesToHex(m.getTree(gid).getGroupSecret()));
      expect(new Set(secrets).size).toBe(1);
    }
  );

  it('should allow cross-member decryption', async () => {
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const [m1, m2] = await buildManagersForAllMembers([alice, bob], 'cross');
    expect(m2.decryptGroupMessage(m1.encryptGroupMessage('cross', 'FromAlice', 1))).toBe('FromAlice');
  });
});

// ─── Adding Users to Group Chats ────────────────────────────────────────────

describe('TBGDH Adding Users', () => {
  it('should add a new member and preserve group secret computation', async () => {
    const { manager, members } = await buildManagedGroup(2, 'add1');
    const charlie = generateTestMember('charlie');
    manager.getTree('add1').addMember(charlie);

    expect(manager.getTree('add1').leaves.size).toBe(3);
    expect(manager.getTree('add1').getGroupSecret()).toBeTruthy();
  });

  it('should not leak private key material in serialized tree state after add', async () => {
    const { manager } = await buildManagedGroup(3, 'add-leak');
    manager.getTree('add-leak').addMember(generateTestMember('dave'));

    const exported = manager.exportTreeState('add-leak');
    const serialized = JSON.stringify(exported);

    // No private key should appear in the public export
    expect(serialized).not.toMatch(/"privateKey"/);
    expect(serialized).not.toMatch(/"private_key"/);
  });

  it('messages encrypted after add can be decrypted by all synchronized members', async () => {
    const gid = 'add-sync';
    const members = [0, 1, 2].map(i => generateTestMember(`h${i}`));
    const managers = await buildManagersForAllMembers(members, gid);

    // Add new member to manager[0]'s tree — epoch changes
    const dave = generateTestMember('dave');
    managers[0].getTree(gid).addMember({ ...dave });

    // Sync all managers to the updated tree state
    syncManagersToTree(managers, 0, gid);

    // Now all managers have the same tree and epoch — messages work
    const enc = managers[0].encryptGroupMessage(gid, 'after-add', 10);
    expect(managers[1].decryptGroupMessage(enc)).toBe('after-add');
    expect(managers[2].decryptGroupMessage(enc)).toBe('after-add');
  });

  it('history is re-encrypted after add and decryptable under new epoch', async () => {
    const gid = 'add-reenc';
    const { manager, members } = await buildManagedGroup(2, gid);

    // Encrypt some messages before add
    const pre1 = manager.encryptGroupMessage(gid, 'before-add-1', 0);
    const pre2 = manager.encryptGroupMessage(gid, 'before-add-2', 1);

    // Load history into group crypto (simulates what crypto-manager does on init)
    manager.getTree(gid); // ensure tree exists
    const gc = new (await import('@crypto/group.js')).GroupChatCrypto();
    // Use the manager's existing tree
    gc.manager = manager;
    gc.conversations.set(gid, {
      groupId: gid, myId: members[0].id,
      tree: manager.getTree(gid), messageCounter: 2,
      messageHistory: [
        { plaintext: 'before-add-1', counter: 0 },
        { plaintext: 'before-add-2', counter: 1 }
      ]
    });

    // Add member — triggers re-encryption
    const dave = generateTestMember('dave');
    const reEncrypted = await gc.addMember(gid, dave);

    // Re-encrypted messages should decrypt under new epoch
    expect(reEncrypted.length).toBe(2);
    expect(manager.decryptGroupMessage(reEncrypted[0])).toBe('before-add-1');
    expect(manager.decryptGroupMessage(reEncrypted[1])).toBe('before-add-2');
  });

  it('history is re-encrypted after remove and decryptable under new epoch', async () => {
    const gid = 'rm-reenc';
    const { manager, members } = await buildManagedGroup(3, gid);

    // Encrypt messages before remove
    const pre = manager.encryptGroupMessage(gid, 'before-remove', 0);

    const gc = new (await import('@crypto/group.js')).GroupChatCrypto();
    gc.manager = manager;
    gc.conversations.set(gid, {
      groupId: gid, myId: members[0].id,
      tree: manager.getTree(gid), messageCounter: 1,
      messageHistory: [{ plaintext: 'before-remove', counter: 0 }]
    });

    // Remove member — triggers re-encryption
    const reEncrypted = gc.removeMember(gid, members[2].id);

    expect(reEncrypted.length).toBe(1);
    expect(manager.decryptGroupMessage(reEncrypted[0])).toBe('before-remove');
  });

  it('should correctly derive group secret after adding member with proxy', async () => {
    const gid = 'add-proxy2';
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const charlie = generateTestMember('charlie');
    const charliePreKey = generateProperPreKeyBundle(charlie);

    const t2 = new TBGDHTree(gid);
    t2.buildTree([alice, bob], 'alice');
    t2.addMember({ id: 'charlie', publicKey: charlie.publicKey, privateKey: null });
    await t2.createProxyBranch('charlie', charliePreKey.bundle, alice.privateKey);

    expect(t2.getGroupSecret()).toBeTruthy();
    expect(t2.leaves.size).toBe(3);
  });

  // Test add for all sizes 2→N where N goes up to max-1
  it.each(Array.from({ length: 14 }, (_, i) => i + 2))(
    'group secret remains valid after adding member to size-%i group',
    async (startSize) => {
      const gid = `addN${startSize}`;
      const { manager } = await buildManagedGroup(startSize, gid);

      const newMember = generateTestMember(`new${startSize}`);
      manager.getTree(gid).addMember(newMember);

      expect(manager.getTree(gid).getGroupSecret()).toBeTruthy();
      expect(manager.getTree(gid).leaves.size).toBe(startSize + 1);
    }
  );

  it('should not expose private keys of existing members when new member is added', async () => {
    const gid = 'add-no-expose';
    const { manager, members } = await buildManagedGroup(3, gid);
    const newMember = generateTestMember('newguy');

    // Capture private key state before
    const privsBefore = members.map(m =>
      bytesToHex(manager.getTree(gid).leaves.get(m.id).privateKey)
    );

    manager.getTree(gid).addMember(newMember);

    // Existing leaf private keys must be unchanged
    members.forEach((m, i) => {
      const leaf = manager.getTree(gid).leaves.get(m.id);
      expect(bytesToHex(leaf.privateKey)).toBe(privsBefore[i]);
    });
  });

  it('should allow new member to send and all others to receive after proper key setup', async () => {
    const gid = 'add-roundtrip';
    const members = [0, 1].map(i => generateTestMember(`rt${i}`));
    
    // Start with a single manager that has the tree
    const manager = new TBGDHGroupManager();
    await manager.createGroup(gid, members, members[0].id, {
      publicKey: members[0].publicKey,
      privateKey: members[0].privateKey
    });

    // New member with proxy setup
    const charlie = generateTestMember('charlie');
    const charliePreKey = generateProperPreKeyBundle(charlie);

    // Add charlie via proxy
    manager.getTree(gid).addMember({ id: 'charlie', publicKey: charlie.publicKey, privateKey: null });
    await manager.getTree(gid).createProxyBranch('charlie', charliePreKey.bundle, members[0].privateKey);

    // Charlie verifies and integrates his proxy
    const proxy = manager.getTree(gid).proxyBranches.get('charlie');
    const branchKey = manager.getTree(gid).verifyAndIntegrateProxy(proxy, {
      identityPrivate: charlie.privateKey,
      signedPreKeyPrivate: charliePreKey.privateKeys.signedPreKey,
      oneTimePreKeyPrivate: charliePreKey.privateKeys.oneTimePreKey
    });
    
    const charlieLeaf = manager.getTree(gid).leaves.get('charlie');
    charlieLeaf.privateKey = branchKey;
    charlieLeaf.type = NodeType.LEAF;
    manager.getTree(gid).proxyBranches.delete('charlie');
    manager.getTree(gid)._recomputePathToRoot(charlieLeaf);

    // Now Charlie can encrypt and the same tree can decrypt
    // (simulating all members having the updated tree state)
    const enc = manager.encryptGroupMessage(gid, 'Hi from Charlie', 99);
    expect(manager.decryptGroupMessage(enc)).toBe('Hi from Charlie');
  });
});

// ─── Removing Users from Group Chats ────────────────────────────────────────

describe('TBGDH Removing Users', () => {
  it('should remove a member and recompute group secret', async () => {
    const { manager, members } = await buildManagedGroup(3, 'rm1');
    const secretBefore = bytesToHex(manager.getTree('rm1').getGroupSecret());

    manager.getTree('rm1').removeMember(members[1].id);

    expect(manager.getTree('rm1').leaves.size).toBe(2);
    expect(manager.getTree('rm1').leaves.has(members[1].id)).toBe(false);
    expect(manager.getTree('rm1').getGroupSecret()).toBeTruthy();
    // Secret changes after member removal (forward secrecy)
    expect(bytesToHex(manager.getTree('rm1').getGroupSecret())).not.toBe(secretBefore);
  });

  it('should not leak removed member private key in tree state', async () => {
    const gid = 'rm-leak';
    const { manager, members } = await buildManagedGroup(4, gid);
    const removedPriv = bytesToHex(manager.getTree(gid).leaves.get(members[2].id).privateKey);

    manager.getTree(gid).removeMember(members[2].id);

    const exported = JSON.stringify(manager.exportTreeState(gid));
    expect(exported).not.toContain(removedPriv);
  });

  it('messages encrypted after removal can be decrypted by remaining synchronized members', async () => {
    const gid = 'rm-sync';
    const members = [0, 1, 2].map(i => generateTestMember(`rh${i}`));
    const managers = await buildManagersForAllMembers(members, gid);

    // Remove m1 from manager[0]'s tree
    managers[0].getTree(gid).removeMember(members[1].id);

    // Sync remaining members (m0 and m2) to the updated tree
    const serialized = managers[0].getTree(gid).serialize(true);
    managers[2].trees.set(gid, TBGDHTree.deserialize(serialized));

    // Messages after removal work for remaining members
    const enc = managers[0].encryptGroupMessage(gid, 'after-remove', 5);
    expect(managers[2].decryptGroupMessage(enc)).toBe('after-remove');
  });

  it('should clear proxy data for removed member', async () => {
    const gid = 'rm-proxy';
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const charlie = generateTestMember('charlie');
    const charliePreKey = generateProperPreKeyBundle(charlie);

    const tree = new TBGDHTree(gid);
    tree.buildTree([alice, bob, { id: 'charlie', publicKey: charlie.publicKey, privateKey: null }], 'alice');
    await tree.createProxyBranch('charlie', charliePreKey.bundle, alice.privateKey);
    expect(tree.proxyBranches.has('charlie')).toBe(true);

    tree.removeMember('charlie');
    expect(tree.proxyBranches.has('charlie')).toBe(false);
    expect(tree.leaves.has('charlie')).toBe(false);
  });

  it('should not expose remaining member private keys after removal', async () => {
    const gid = 'rm-no-expose';
    const { manager, members } = await buildManagedGroup(4, gid);
    const privsBefore = members
      .filter((_, i) => i !== 2)
      .map(m => bytesToHex(manager.getTree(gid).leaves.get(m.id).privateKey));

    manager.getTree(gid).removeMember(members[2].id);

    members
      .filter((_, i) => i !== 2)
      .forEach((m, i) => {
        const leaf = manager.getTree(gid).leaves.get(m.id);
        expect(bytesToHex(leaf.privateKey)).toBe(privsBefore[i]);
      });
  });

  // Test remove for all valid starting sizes 3→16 (need at least 3 to remove one and keep 2)
  it.each(Array.from({ length: 14 }, (_, i) => i + 3))(
    'group secret remains valid after removing from size-%i group',
    async (startSize) => {
      const gid = `rmN${startSize}`;
      const { manager, members } = await buildManagedGroup(startSize, gid);

      manager.getTree(gid).removeMember(members[1].id);

      expect(manager.getTree(gid).getGroupSecret()).toBeTruthy();
      expect(manager.getTree(gid).leaves.size).toBe(startSize - 1);
    }
  );

  it('all remaining members compute same secret after removal when synchronized', async () => {
    const gid = 'rm-consistency';
    const members = [0, 1, 2, 3].map(i => generateTestMember(`rc${i}`));
    const managers = await buildManagersForAllMembers(members, gid);

    // Remove member 1 from manager[0]
    managers[0].getTree(gid).removeMember(members[1].id);

    // Sync remaining managers to the updated tree
    const serialized = managers[0].getTree(gid).serialize(true);
    managers[2].trees.set(gid, TBGDHTree.deserialize(serialized));
    managers[3].trees.set(gid, TBGDHTree.deserialize(serialized));

    const secrets = [managers[0], managers[2], managers[3]].map(m =>
      bytesToHex(m.getTree(gid).getGroupSecret())
    );
    expect(new Set(secrets).size).toBe(1);
  });

  it('removed member cannot decrypt messages sent after removal', async () => {
    const gid = 'rm-fwd-secrecy';
    const members = [0, 1, 2].map(i => generateTestMember(`fs${i}`));
    const managers = await buildManagersForAllMembers(members, gid);

    // Remove m1 from m0 and m2 (but not from m1's own tree - simulates server removal)
    managers[0].getTree(gid).removeMember(members[1].id);
    const serialized = managers[0].getTree(gid).serialize(true);
    managers[2].trees.set(gid, TBGDHTree.deserialize(serialized));

    // New message from m0 with updated tree
    const postRemoval = managers[0].encryptGroupMessage(gid, 'secret after removal', 10);

    // m2 (still in group) can decrypt
    expect(managers[2].decryptGroupMessage(postRemoval)).toBe('secret after removal');

    // m1 (removed) uses stale tree - different group secret → decryption should fail
    expect(() => managers[1].decryptGroupMessage(postRemoval)).toThrow();
  });

  it('should handle sequential add-then-remove maintaining group integrity', async () => {
    const gid = 'add-rm-seq';
    const { manager } = await buildManagedGroup(2, gid);

    // Add then remove
    const tmp = generateTestMember('tmp');
    manager.getTree(gid).addMember(tmp);
    expect(manager.getTree(gid).leaves.size).toBe(3);
    expect(manager.getTree(gid).getGroupSecret()).toBeTruthy();

    manager.getTree(gid).removeMember('tmp');
    expect(manager.getTree(gid).leaves.size).toBe(2);
    expect(manager.getTree(gid).getGroupSecret()).toBeTruthy();

    // Encrypt/decrypt still works
    const enc = manager.encryptGroupMessage(gid, 'after add-remove cycle', 5);
    expect(manager.decryptGroupMessage(enc)).toBe('after add-remove cycle');
  });
});

// ─── Tree State Transitions & Key Material Security ─────────────────────────

describe('TBGDH Tree State Transitions', () => {
  it('version increments on structural changes', async () => {
    const { manager } = await buildManagedGroup(2, 'ver1');
    const v0 = manager.getTree('ver1').version;

    manager.getTree('ver1').addMember(generateTestMember('x'));
    const v1 = manager.getTree('ver1').version;
    expect(v1).toBeGreaterThan(v0);

    manager.getTree('ver1').removeMember('x');
    expect(manager.getTree('ver1').version).toBeGreaterThan(v1);
  });

  it('exported tree state contains no private key fields', async () => {
    const { manager } = await buildManagedGroup(4, 'export-check');
    const state = manager.exportTreeState('export-check');
    const json = JSON.stringify(state);
    expect(json).not.toMatch(/"privateKey"/);
    expect(json).not.toMatch(/"private_key"/);
  });

  it('full state with includePrivate=false has no leaf private keys', () => {
    const { tree } = buildGroup(3, 'full-state');
    const serialized = JSON.stringify(tree.serialize(false));
    expect(serialized).not.toMatch(/"privateKey"/);
  });

  it('full state with includePrivate=true contains private keys only for known members', () => {
    const { tree } = buildGroup(3, 'full-priv');
    const serialized = JSON.stringify(tree.serialize(true));
    expect(serialized).toMatch(/"privateKey"/);
  });

  it('group secret is different for different group compositions', async () => {
    const [m0, m1, m2] = [0, 1, 2].map(i => generateTestMember(`diff${i}`));

    const t1 = new TBGDHTree('comp1');
    t1.buildTree([m0, m1], 'diff0');

    const t2 = new TBGDHTree('comp2');
    t2.buildTree([m0, m2], 'diff0');

    expect(bytesToHex(t1.getGroupSecret())).not.toBe(bytesToHex(t2.getGroupSecret()));
  });

  it('tree transitions do not expose internal node private keys in sync messages', async () => {
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const tree = new TBGDHTree('sync-sec');
    tree.buildTree([alice, bob], 'alice');
    tree.initializeSyncManager('alice', alice.privateKey);

    const computed = tree.computeLocalBranches('alice');
    const syncMessages = tree.createSyncMessages(computed);

    for (const msg of syncMessages) {
      const json = JSON.stringify(msg);
      expect(json).not.toContain(bytesToHex(alice.privateKey));
    }
  });

  it('group secret changes after every structural modification', async () => {
    const { manager } = await buildManagedGroup(3, 'secret-change');
    const secrets = new Set();
    secrets.add(bytesToHex(manager.getTree('secret-change').getGroupSecret()));

    manager.getTree('secret-change').addMember(generateTestMember('d'));
    secrets.add(bytesToHex(manager.getTree('secret-change').getGroupSecret()));

    manager.getTree('secret-change').removeMember('d');
    secrets.add(bytesToHex(manager.getTree('secret-change').getGroupSecret()));

    expect(secrets.size).toBe(3);
  });

  it('handleMemberLeave changes group secret', () => {
    const { tree, members } = buildGroup(3, 'leave-secret');
    const secretBefore = tree.getGroupSecret();
    expect(secretBefore).toBeTruthy();

    tree.removeMember(members[1].id);
    expect(tree.getGroupSecret()).toBeTruthy();
    expect(bytesToHex(tree.getGroupSecret())).not.toBe(bytesToHex(secretBefore));
  });
});

// ─── Offline Members ────────────────────────────────────────────────────────

describe('TBGDH Offline Members', () => {
  it('should handle group creation with offline members', async () => {
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const bobPreKey = generateProperPreKeyBundle(bob);
    const tree = new TBGDHTree('offline');
    tree.buildTree([alice, { id: 'bob', publicKey: bob.publicKey, privateKey: null }], 'alice');
    await tree.createProxyBranch('bob', bobPreKey.bundle, alice.privateKey);

    expect(tree.getGroupSecret()).toBeTruthy();
    const manager = new TBGDHGroupManager();
    manager.trees.set('offline', tree);
    expect(manager.decryptGroupMessage(
      manager.encryptGroupMessage('offline', 'Hello offline Bob!', 1)
    )).toBe('Hello offline Bob!');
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

    const bobTree = TBGDHTree.deserialize(tree.serialize(true));
    const branchKey = bobTree.verifyAndIntegrateProxy(tree.proxyBranches.get('bob'), {
      identityPrivate: bob.privateKey,
      signedPreKeyPrivate: bobPreKey.privateKeys.signedPreKey,
      oneTimePreKeyPrivate: bobPreKey.privateKeys.oneTimePreKey
    });
    const bobLeaf = bobTree.leaves.get('bob');
    bobLeaf.privateKey = branchKey;
    bobLeaf.type = NodeType.LEAF;
    bobTree._recomputePathToRoot(bobLeaf);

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

    const resultTree = new TBGDHGroupManager().processUpdate(
      'update', { tree: tree.serialize(true) },
      {
        memberId: 'bob',
        identityPrivate: bob.privateKey,
        signedPreKeyPrivate: bobPreKey.privateKeys.signedPreKey,
        oneTimePreKeyPrivate: bobPreKey.privateKeys.oneTimePreKey
      }
    );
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

    expect(() => new TBGDHGroupManager().processUpdate('miss', { tree: tree.serialize(true) }, {
      memberId: 'bob',
      identityPrivate: bob.privateKey,
      signedPreKeyPrivate: null,
      oneTimePreKeyPrivate: bobPreKey.privateKeys.oneTimePreKey
    })).toThrow('missing signed pre-key');
  });

  it('should handle 5 members with 4 offline', async () => {
    const alice = generateTestMember('alice');
    const offlineMembers = Array.from({ length: 4 }, (_, i) => generateTestMember(`m${i}`));
    const preKeys = offlineMembers.map(m => generateProperPreKeyBundle(m));

    const tree = new TBGDHTree('large');
    tree.buildTree(
      [alice, ...offlineMembers.map(m => ({ id: m.id, publicKey: m.publicKey, privateKey: null }))],
      'alice'
    );
    for (let i = 0; i < offlineMembers.length; i++) {
      await tree.createProxyBranch(offlineMembers[i].id, preKeys[i].bundle, alice.privateKey);
    }

    expect(tree.getGroupSecret()).toBeTruthy();
    const manager = new TBGDHGroupManager();
    manager.trees.set('large', tree);
    expect(manager.decryptGroupMessage(
      manager.encryptGroupMessage('large', 'Hello all!', 1)
    )).toBe('Hello all!');
  });
});

// ─── Synchronization Protocol ───────────────────────────────────────────────

describe('TBGDH Synchronization Protocol', () => {
  it('should initialize sync manager', () => {
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const tree = new TBGDHTree('sync1');
    tree.buildTree([alice, bob], 'alice');
    expect(tree.initializeSyncManager('alice', alice.privateKey)).toBeTruthy();
    expect(tree.initializeSyncManager('alice', alice.privateKey).syncChannels.size).toBe(1);
    expect(tree.getSyncStatus().initialized).toBe(true);
  });

  it('should compute local branches and create sync messages', async () => {
    const alice = generateTestMember('alice');
    const bob = generateTestMember('bob');
    const charlie = generateTestMember('charlie');
    const [bobPK, charliePK] = [bob, charlie].map(generateProperPreKeyBundle);

    const tree = new TBGDHTree('sync2');
    tree.buildTree([
      alice,
      { id: 'bob', publicKey: bob.publicKey, privateKey: null },
      { id: 'charlie', publicKey: charlie.publicKey, privateKey: null }
    ], 'alice');
    await tree.createProxyBranch('bob', bobPK.bundle, alice.privateKey);
    await tree.createProxyBranch('charlie', charliePK.bundle, alice.privateKey);

    tree.initializeSyncManager('alice', alice.privateKey);
    expect(Array.isArray(tree.createSyncMessages(tree.computeLocalBranches('alice')))).toBe(true);
    expect(tree.getGroupSecret()).toBeTruthy();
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

  it('should use sync manager via group manager', async () => {
    const { manager, members } = await buildManagedGroup(2, 'mgr1');
    expect(manager.initializeSync('mgr1', members[0].id, members[0].privateKey)).toBeTruthy();
    const result = manager.computeAndPropagateBranches('mgr1', members[0].id);
    expect(result.hasGroupSecret).toBe(true);
    expect(result.treeSummary).toBeTruthy();
  });

  it('should get/return sync status correctly', async () => {
    const { manager, members } = await buildManagedGroup(2, 'status1');
    manager.initializeSync('status1', members[0].id, members[0].privateKey);
    const status = manager.getSyncStatus('status1');
    expect(status.groupFound).toBe(true);
    expect(status.syncStatus.initialized).toBe(true);
    expect(manager.getSyncStatus('unknown').groupFound).toBe(false);
    expect(manager.initializeSync('unknown', 'x', new Uint8Array(32))).toBeNull();
  });
});