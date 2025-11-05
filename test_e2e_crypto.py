"""
Comprehensive Test Suite for E2E Encryption Implementation

This test suite covers both direct chat and group chat cryptographic functionality,
including key derivation, message encryption/decryption, and group secret management.

Test categories:
1. Key pair derivation and serialization
2. Direct chat encryption (2-party ECDH)
3. Group chat encryption (encrypted group secret)
4. Message encryption/decryption with forward secrecy
5. Group secret rotation
6. Error handling and edge cases
"""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'flask-chat-app'))

import unittest
from e2e_crypto import (
    E2EKeyPair, PublicKeyBundle, ConversationCrypto,
    E2ECryptoManager, E2EMessageProcessor
)
import base64
from cryptography.hazmat.primitives.asymmetric import x25519


class TestKeyPairDerivation(unittest.TestCase):
    """Test key pair generation and derivation."""
    
    def test_passphrase_derivation_deterministic(self):
        """Key derivation from same passphrase and salt should be deterministic."""
        passphrase = "test_passphrase_123"
        salt = os.urandom(32)
        
        keypair1, _ = E2ECryptoManager.derive_keypair_from_passphrase(passphrase, salt)
        keypair2, _ = E2ECryptoManager.derive_keypair_from_passphrase(passphrase, salt)
        
        self.assertEqual(
            keypair1.get_private_key_bytes(),
            keypair2.get_private_key_bytes(),
            "Private keys should be identical for same passphrase and salt"
        )
        self.assertEqual(
            keypair1.get_public_key_bytes(),
            keypair2.get_public_key_bytes(),
            "Public keys should be identical"
        )
    
    def test_different_salts_produce_different_keys(self):
        """Different salts should produce different keys."""
        passphrase = "test_passphrase_123"
        salt1 = os.urandom(32)
        salt2 = os.urandom(32)
        
        keypair1, _ = E2ECryptoManager.derive_keypair_from_passphrase(passphrase, salt1)
        keypair2, _ = E2ECryptoManager.derive_keypair_from_passphrase(passphrase, salt2)
        
        self.assertNotEqual(
            keypair1.get_private_key_bytes(),
            keypair2.get_private_key_bytes(),
            "Different salts should produce different keys"
        )
    
    def test_different_passphrases_produce_different_keys(self):
        """Different passphrases should produce different keys."""
        salt = os.urandom(32)
        keypair1, _ = E2ECryptoManager.derive_keypair_from_passphrase("passphrase1", salt)
        keypair2, _ = E2ECryptoManager.derive_keypair_from_passphrase("passphrase2", salt)
        
        self.assertNotEqual(
            keypair1.get_private_key_bytes(),
            keypair2.get_private_key_bytes(),
            "Different passphrases should produce different keys"
        )
    
    def test_public_key_bundle_serialization(self):
        """Test public key bundle serialization and deserialization."""
        keypair, _ = E2ECryptoManager.derive_keypair_from_passphrase("test", os.urandom(32))
        bundle = E2ECryptoManager.create_public_key_bundle(keypair)
        
        # Serialize to dict
        bundle_dict = bundle.to_dict()
        self.assertIn('identity_key', bundle_dict)
        
        # Deserialize from dict
        restored_bundle = PublicKeyBundle.from_dict(bundle_dict)
        self.assertEqual(
            bundle.identity_key,
            restored_bundle.identity_key,
            "Serialization should be reversible"
        )


class TestDirectChatEncryption(unittest.TestCase):
    """Test direct chat (2-party) encryption scheme."""
    
    def setUp(self):
        """Set up test users."""
        self.alice_keypair, _ = E2ECryptoManager.derive_keypair_from_passphrase(
            "alice_passphrase", os.urandom(32)
        )
        self.bob_keypair, _ = E2ECryptoManager.derive_keypair_from_passphrase(
            "bob_passphrase", os.urandom(32)
        )
        self.alice_bundle = E2ECryptoManager.create_public_key_bundle(self.alice_keypair)
        self.bob_bundle = E2ECryptoManager.create_public_key_bundle(self.bob_keypair)
    
    def test_shared_secret_symmetry(self):
        """Both parties should compute the same shared secret."""
        alice_shared = E2ECryptoManager.compute_shared_secret_direct_chat(
            self.alice_keypair, self.bob_bundle
        )
        bob_shared = E2ECryptoManager.compute_shared_secret_direct_chat(
            self.bob_keypair, self.alice_bundle
        )
        
        self.assertEqual(alice_shared, bob_shared, "Shared secrets must match")
    
    def test_master_seed_derivation(self):
        """Both parties should derive the same master seed."""
        shared_secret = E2ECryptoManager.compute_shared_secret_direct_chat(
            self.alice_keypair, self.bob_bundle
        )
        
        chat_id = "test_chat_123"
        nonce = E2ECryptoManager.generate_chat_nonce()
        
        alice_seed = E2ECryptoManager.derive_master_seed(shared_secret, chat_id, nonce)
        bob_seed = E2ECryptoManager.derive_master_seed(shared_secret, chat_id, nonce)
        
        self.assertEqual(alice_seed, bob_seed, "Master seeds must match")
        self.assertEqual(len(alice_seed), 32, "Master seed should be 32 bytes")
    
    def test_different_chat_ids_produce_different_seeds(self):
        """Different chat IDs should produce different master seeds."""
        shared_secret = E2ECryptoManager.compute_shared_secret_direct_chat(
            self.alice_keypair, self.bob_bundle
        )
        nonce = E2ECryptoManager.generate_chat_nonce()
        
        seed1 = E2ECryptoManager.derive_master_seed(shared_secret, "chat_1", nonce)
        seed2 = E2ECryptoManager.derive_master_seed(shared_secret, "chat_2", nonce)
        
        self.assertNotEqual(seed1, seed2, "Different chat IDs should produce different seeds")


class TestGroupChatEncryption(unittest.TestCase):
    """Test group chat encryption scheme."""
    
    def setUp(self):
        """Set up test group members."""
        self.alice_keypair, _ = E2ECryptoManager.derive_keypair_from_passphrase(
            "alice_pass", os.urandom(32)
        )
        self.bob_keypair, _ = E2ECryptoManager.derive_keypair_from_passphrase(
            "bob_pass", os.urandom(32)
        )
        self.charlie_keypair, _ = E2ECryptoManager.derive_keypair_from_passphrase(
            "charlie_pass", os.urandom(32)
        )
        
        self.alice_bundle = E2ECryptoManager.create_public_key_bundle(self.alice_keypair)
        self.bob_bundle = E2ECryptoManager.create_public_key_bundle(self.bob_keypair)
        self.charlie_bundle = E2ECryptoManager.create_public_key_bundle(self.charlie_keypair)
    
    def test_group_secret_generation(self):
        """Group secret should be 32 bytes of random data."""
        secret1 = E2ECryptoManager.generate_group_secret()
        secret2 = E2ECryptoManager.generate_group_secret()
        
        self.assertEqual(len(secret1), 32, "Group secret should be 32 bytes")
        self.assertNotEqual(secret1, secret2, "Each generation should produce unique secret")
    
    def test_encrypt_decrypt_group_secret_single_member(self):
        """Member should be able to decrypt their encrypted group secret."""
        group_secret = E2ECryptoManager.generate_group_secret()
        
        # Encrypt for Alice
        encrypted = E2ECryptoManager.encrypt_group_secret_for_member(
            group_secret, self.alice_bundle
        )
        
        # Alice decrypts
        decrypted = E2ECryptoManager.decrypt_group_secret(encrypted, self.alice_keypair)
        
        self.assertEqual(group_secret, decrypted, "Decrypted secret should match original")
    
    def test_encrypt_group_secret_for_multiple_members(self):
        """All members should be able to decrypt the same group secret."""
        group_secret = E2ECryptoManager.generate_group_secret()
        
        # Encrypt for each member
        encrypted_for_alice = E2ECryptoManager.encrypt_group_secret_for_member(
            group_secret, self.alice_bundle
        )
        encrypted_for_bob = E2ECryptoManager.encrypt_group_secret_for_member(
            group_secret, self.bob_bundle
        )
        encrypted_for_charlie = E2ECryptoManager.encrypt_group_secret_for_member(
            group_secret, self.charlie_bundle
        )
        
        # Each member decrypts
        alice_decrypted = E2ECryptoManager.decrypt_group_secret(
            encrypted_for_alice, self.alice_keypair
        )
        bob_decrypted = E2ECryptoManager.decrypt_group_secret(
            encrypted_for_bob, self.bob_keypair
        )
        charlie_decrypted = E2ECryptoManager.decrypt_group_secret(
            encrypted_for_charlie, self.charlie_keypair
        )
        
        # All should get the same secret
        self.assertEqual(alice_decrypted, group_secret)
        self.assertEqual(bob_decrypted, group_secret)
        self.assertEqual(charlie_decrypted, group_secret)
    
    def test_wrong_key_cannot_decrypt_group_secret(self):
        """Using wrong private key should fail to decrypt."""
        group_secret = E2ECryptoManager.generate_group_secret()
        
        # Encrypt for Alice
        encrypted = E2ECryptoManager.encrypt_group_secret_for_member(
            group_secret, self.alice_bundle
        )
        
        # Bob tries to decrypt (should fail)
        with self.assertRaises(ValueError):
            E2ECryptoManager.decrypt_group_secret(encrypted, self.bob_keypair)
    
    def test_tampered_encrypted_secret_fails_decryption(self):
        """Tampering with encrypted data should cause decryption to fail."""
        group_secret = E2ECryptoManager.generate_group_secret()
        
        encrypted = E2ECryptoManager.encrypt_group_secret_for_member(
            group_secret, self.alice_bundle
        )
        
        # Tamper with ciphertext
        original_ct = encrypted['encrypted_secret']
        tampered_ct = base64.b64encode(
            bytes([b ^ 0xFF for b in base64.b64decode(original_ct)])
        ).decode('utf-8')
        encrypted['encrypted_secret'] = tampered_ct
        
        # Should fail authentication
        with self.assertRaises(ValueError):
            E2ECryptoManager.decrypt_group_secret(encrypted, self.alice_keypair)
    
    def test_group_master_seed_derivation(self):
        """All members should derive the same master seed from group secret."""
        group_secret = E2ECryptoManager.generate_group_secret()
        chat_id = "group_chat_123"
        nonce = E2ECryptoManager.generate_chat_nonce()
        
        # Each member derives master seed
        alice_seed = E2ECryptoManager.derive_group_master_seed(group_secret, chat_id, nonce)
        bob_seed = E2ECryptoManager.derive_group_master_seed(group_secret, chat_id, nonce)
        charlie_seed = E2ECryptoManager.derive_group_master_seed(group_secret, chat_id, nonce)
        
        self.assertEqual(alice_seed, bob_seed, "All members should derive same seed")
        self.assertEqual(bob_seed, charlie_seed, "All members should derive same seed")
        self.assertEqual(len(alice_seed), 32, "Master seed should be 32 bytes")
    
    def test_group_seed_different_from_direct_seed(self):
        """Group chat seed should use different derivation than direct chat."""
        secret = os.urandom(32)
        chat_id = "chat_123"
        nonce = E2ECryptoManager.generate_chat_nonce()
        
        direct_seed = E2ECryptoManager.derive_master_seed(secret, chat_id, nonce)
        group_seed = E2ECryptoManager.derive_group_master_seed(secret, chat_id, nonce)
        
        self.assertNotEqual(
            direct_seed, group_seed,
            "Direct and group seeds should differ for same inputs"
        )


class TestGroupSecretRotation(unittest.TestCase):
    """Test group secret rotation for member changes."""
    
    def test_rotate_group_secret(self):
        """Rotating group secret should produce new secret."""
        old_secret = E2ECryptoManager.generate_group_secret()
        new_secret, nonce = E2ECryptoManager.rotate_group_secret(
            old_secret, "member_added"
        )
        
        self.assertNotEqual(old_secret, new_secret, "New secret should differ from old")
        self.assertEqual(len(new_secret), 32, "New secret should be 32 bytes")
        self.assertEqual(len(nonce), 32, "Rotation nonce should be 32 bytes")
    
    def test_rotation_is_deterministic_with_same_nonce(self):
        """Same rotation nonce should produce same new secret."""
        old_secret = E2ECryptoManager.generate_group_secret()
        rotation_nonce = os.urandom(32)
        
        new_secret1, _ = E2ECryptoManager.rotate_group_secret(
            old_secret, "member_added", rotation_nonce
        )
        new_secret2, _ = E2ECryptoManager.rotate_group_secret(
            old_secret, "member_added", rotation_nonce
        )
        
        self.assertEqual(new_secret1, new_secret2, "Rotation should be deterministic")
    
    def test_different_rotation_reasons_produce_different_secrets(self):
        """Different rotation reasons should produce different secrets."""
        old_secret = E2ECryptoManager.generate_group_secret()
        rotation_nonce = os.urandom(32)
        
        new_secret1, _ = E2ECryptoManager.rotate_group_secret(
            old_secret, "member_added", rotation_nonce
        )
        new_secret2, _ = E2ECryptoManager.rotate_group_secret(
            old_secret, "member_removed", rotation_nonce
        )
        
        self.assertNotEqual(
            new_secret1, new_secret2,
            "Different reasons should produce different secrets"
        )


class TestMessageEncryption(unittest.TestCase):
    """Test message encryption and decryption."""
    
    def test_encrypt_decrypt_message(self):
        """Message should be encrypted and decrypted successfully."""
        key = os.urandom(32)
        original_message = "Hello, this is a test message!"
        
        encrypted = E2ECryptoManager.encrypt_message(original_message, key)
        decrypted = E2ECryptoManager.decrypt_message(encrypted, key)
        
        self.assertEqual(original_message, decrypted, "Decrypted message should match original")
    
    def test_encrypt_with_associated_data(self):
        """Associated data should be authenticated."""
        key = os.urandom(32)
        message = "Test message"
        associated_data = b"chat_123:0"
        
        encrypted = E2ECryptoManager.encrypt_message(message, key, associated_data)
        decrypted = E2ECryptoManager.decrypt_message(encrypted, key, associated_data)
        
        self.assertEqual(message, decrypted)
    
    def test_wrong_associated_data_fails(self):
        """Wrong associated data should fail authentication."""
        key = os.urandom(32)
        message = "Test message"
        
        encrypted = E2ECryptoManager.encrypt_message(message, key, b"correct_data")
        
        with self.assertRaises(Exception):
            E2ECryptoManager.decrypt_message(encrypted, key, b"wrong_data")
    
    def test_wrong_key_fails_decryption(self):
        """Wrong key should fail decryption."""
        key1 = os.urandom(32)
        key2 = os.urandom(32)
        message = "Test message"
        
        encrypted = E2ECryptoManager.encrypt_message(message, key1)
        
        with self.assertRaises(Exception):
            E2ECryptoManager.decrypt_message(encrypted, key2)
    
    def test_tampered_ciphertext_fails(self):
        """Tampering with ciphertext should fail authentication."""
        key = os.urandom(32)
        message = "Test message"
        
        encrypted = E2ECryptoManager.encrypt_message(message, key)
        
        # Tamper with ciphertext
        original_ct = encrypted['ciphertext']
        tampered_ct = base64.b64encode(
            bytes([b ^ 0xFF for b in base64.b64decode(original_ct)])
        ).decode('utf-8')
        encrypted['ciphertext'] = tampered_ct
        
        with self.assertRaises(Exception):
            E2ECryptoManager.decrypt_message(encrypted, key)


class TestConversationCrypto(unittest.TestCase):
    """Test conversation-level cryptographic state management."""
    
    def test_conversation_initialization(self):
        """Conversation should initialize with master seed."""
        master_seed = os.urandom(32)
        conv = ConversationCrypto(master_seed, initial_counter=0)
        
        self.assertEqual(conv.master_seed, master_seed)
        self.assertEqual(conv.counter, 0)
        self.assertEqual(conv.current_chain_key, master_seed)
    
    def test_message_key_derivation(self):
        """Message keys should be derived from chain state."""
        master_seed = os.urandom(32)
        conv = ConversationCrypto(master_seed)
        
        key0 = conv.derive_message_key(0)
        conv.advance_chain()
        key1 = conv.derive_message_key(1)
        
        self.assertNotEqual(key0, key1, "Each message should have unique key")
        self.assertEqual(len(key0), 32, "Message key should be 32 bytes")
    
    def test_forward_secrecy(self):
        """Multiple messages should use different keys."""
        master_seed = os.urandom(32)
        conv = ConversationCrypto(master_seed)
        
        keys = []
        for i in range(5):
            key = conv.derive_message_key(i)
            keys.append(key)
            conv.advance_chain()
        
        # All keys should be unique
        unique_keys = set(keys)
        self.assertEqual(len(unique_keys), 5, "All message keys should be unique")
    
    def test_chain_advancement(self):
        """Chain should advance correctly."""
        master_seed = os.urandom(32)
        conv = ConversationCrypto(master_seed)
        
        initial_chain_key = conv.current_chain_key
        initial_counter = conv.counter
        
        conv.advance_chain()
        
        self.assertNotEqual(
            conv.current_chain_key, initial_chain_key,
            "Chain key should change after advancement"
        )
        self.assertEqual(conv.counter, initial_counter + 1, "Counter should increment")
    
    def test_derive_message_key_auto_advances(self):
        """Deriving future message key should auto-advance chain."""
        master_seed = os.urandom(32)
        conv = ConversationCrypto(master_seed)
        
        # Derive key for counter 5 (should auto-advance to that point)
        key5 = conv.derive_message_key(5)
        
        self.assertEqual(conv.counter, 5, "Counter should advance to requested position")
        self.assertEqual(len(key5), 32, "Message key should be valid")


class TestMessageProcessor(unittest.TestCase):
    """Test high-level message processing."""
    
    def setUp(self):
        """Set up message processor."""
        self.processor = E2EMessageProcessor()
        self.conversation_id = "test_conv_123"
        self.master_seed = os.urandom(32)
    
    def test_initialize_conversation(self):
        """Conversation should be initialized properly."""
        self.processor.initialize_conversation(self.conversation_id, self.master_seed)
        
        self.assertIn(self.conversation_id, self.processor.conversation_states)
    
    def test_encrypt_decrypt_outbound_message(self):
        """Outbound message should encrypt and decrypt correctly."""
        self.processor.initialize_conversation(self.conversation_id, self.master_seed)
        
        original_message = "Test message for encryption"
        counter = 0
        
        encrypted = self.processor.encrypt_outbound_message(
            self.conversation_id, original_message, counter
        )
        
        # Reset conversation state for decryption
        self.processor.initialize_conversation(self.conversation_id, self.master_seed)
        
        decrypted = self.processor.decrypt_inbound_message(
            self.conversation_id, encrypted
        )
        
        self.assertEqual(original_message, decrypted)
    
    def test_multiple_messages_with_counters(self):
        """Multiple messages with different counters should work."""
        self.processor.initialize_conversation(self.conversation_id, self.master_seed)
        
        messages = ["Message 1", "Message 2", "Message 3"]
        encrypted_messages = []
        
        for i, msg in enumerate(messages):
            encrypted = self.processor.encrypt_outbound_message(
                self.conversation_id, msg, i
            )
            encrypted_messages.append(encrypted)
        
        # Decrypt in order
        self.processor.initialize_conversation(self.conversation_id, self.master_seed)
        
        for i, encrypted in enumerate(encrypted_messages):
            decrypted = self.processor.decrypt_inbound_message(
                self.conversation_id, encrypted
            )
            self.assertEqual(messages[i], decrypted)
    
    def test_uninitialized_conversation_raises_error(self):
        """Operations on uninitialized conversation should raise error."""
        with self.assertRaises(ValueError):
            self.processor.encrypt_outbound_message("nonexistent_conv", "test", 0)


class TestEndToEndGroupChatScenario(unittest.TestCase):
    """Test complete end-to-end group chat scenario."""
    
    def test_three_member_group_chat(self):
        """Test complete flow for 3-member group chat."""
        # Setup: Create 3 users
        alice_keypair, _ = E2ECryptoManager.derive_keypair_from_passphrase(
            "alice", os.urandom(32)
        )
        bob_keypair, _ = E2ECryptoManager.derive_keypair_from_passphrase(
            "bob", os.urandom(32)
        )
        charlie_keypair, _ = E2ECryptoManager.derive_keypair_from_passphrase(
            "charlie", os.urandom(32)
        )
        
        alice_bundle = E2ECryptoManager.create_public_key_bundle(alice_keypair)
        bob_bundle = E2ECryptoManager.create_public_key_bundle(bob_keypair)
        charlie_bundle = E2ECryptoManager.create_public_key_bundle(charlie_keypair)
        
        # Step 1: Alice creates group and generates group secret
        group_secret = E2ECryptoManager.generate_group_secret()
        
        # Step 2: Alice encrypts group secret for all members
        encrypted_for_alice = E2ECryptoManager.encrypt_group_secret_for_member(
            group_secret, alice_bundle
        )
        encrypted_for_bob = E2ECryptoManager.encrypt_group_secret_for_member(
            group_secret, bob_bundle
        )
        encrypted_for_charlie = E2ECryptoManager.encrypt_group_secret_for_member(
            group_secret, charlie_bundle
        )
        
        # Step 3: Each member decrypts group secret
        alice_group_secret = E2ECryptoManager.decrypt_group_secret(
            encrypted_for_alice, alice_keypair
        )
        bob_group_secret = E2ECryptoManager.decrypt_group_secret(
            encrypted_for_bob, bob_keypair
        )
        charlie_group_secret = E2ECryptoManager.decrypt_group_secret(
            encrypted_for_charlie, charlie_keypair
        )
        
        # Verify all have same group secret
        self.assertEqual(alice_group_secret, group_secret)
        self.assertEqual(bob_group_secret, group_secret)
        self.assertEqual(charlie_group_secret, group_secret)
        
        # Step 4: All derive same master seed
        chat_id = "group_123"
        nonce = E2ECryptoManager.generate_chat_nonce()
        
        alice_master = E2ECryptoManager.derive_group_master_seed(
            alice_group_secret, chat_id, nonce
        )
        bob_master = E2ECryptoManager.derive_group_master_seed(
            bob_group_secret, chat_id, nonce
        )
        charlie_master = E2ECryptoManager.derive_group_master_seed(
            charlie_group_secret, chat_id, nonce
        )
        
        self.assertEqual(alice_master, bob_master)
        self.assertEqual(bob_master, charlie_master)
        
        # Step 5: Alice sends encrypted message
        alice_processor = E2EMessageProcessor()
        alice_processor.initialize_conversation(chat_id, alice_master)
        
        message = "Hello group!"
        encrypted_message = alice_processor.encrypt_outbound_message(chat_id, message, 0)
        
        # Step 6: Bob and Charlie decrypt the message
        bob_processor = E2EMessageProcessor()
        bob_processor.initialize_conversation(chat_id, bob_master)
        bob_decrypted = bob_processor.decrypt_inbound_message(chat_id, encrypted_message)
        
        charlie_processor = E2EMessageProcessor()
        charlie_processor.initialize_conversation(chat_id, charlie_master)
        charlie_decrypted = charlie_processor.decrypt_inbound_message(chat_id, encrypted_message)
        
        self.assertEqual(bob_decrypted, message)
        self.assertEqual(charlie_decrypted, message)


class TestGroupMemberManagement(unittest.TestCase):
    """Test group member addition and removal scenarios."""
    
    def setUp(self):
        """Set up test group with multiple members."""
        # Create 5 test users
        self.users = {}
        self.bundles = {}
        usernames = ['alice', 'bob', 'charlie', 'david', 'eve']
        
        for username in usernames:
            keypair, _ = E2ECryptoManager.derive_keypair_from_passphrase(
                f"{username}_pass", os.urandom(32)
            )
            self.users[username] = keypair
            self.bundles[username] = E2ECryptoManager.create_public_key_bundle(keypair)
    
    def test_add_member_to_existing_group(self):
        """Test adding a new member to an existing group."""
        # Initial group: alice, bob, charlie
        initial_members = ['alice', 'bob', 'charlie']
        
        # Step 1: Create initial group secret
        old_group_secret = E2ECryptoManager.generate_group_secret()
        
        # Encrypt for initial members
        encrypted_secrets_old = {}
        for member in initial_members:
            encrypted_secrets_old[member] = E2ECryptoManager.encrypt_group_secret_for_member(
                old_group_secret, self.bundles[member]
            )
        
        # Verify initial members can decrypt
        for member in initial_members:
            decrypted = E2ECryptoManager.decrypt_group_secret(
                encrypted_secrets_old[member], self.users[member]
            )
            self.assertEqual(decrypted, old_group_secret, 
                           f"{member} should decrypt initial secret")
        
        # Step 2: Add David to the group (with backward secrecy)
        # Generate NEW secret so David can't read old messages
        new_group_secret = E2ECryptoManager.generate_group_secret()
        
        # Encrypt new secret for ALL members (including David)
        new_members = initial_members + ['david']
        encrypted_secrets_new = {}
        for member in new_members:
            encrypted_secrets_new[member] = E2ECryptoManager.encrypt_group_secret_for_member(
                new_group_secret, self.bundles[member]
            )
        
        # Step 3: Verify all members can decrypt new secret
        for member in new_members:
            decrypted = E2ECryptoManager.decrypt_group_secret(
                encrypted_secrets_new[member], self.users[member]
            )
            self.assertEqual(decrypted, new_group_secret,
                           f"{member} should decrypt new secret")
        
        # Step 4: Verify David cannot decrypt old messages (backward secrecy)
        # David tries to decrypt old group secret - should fail
        with self.assertRaises(ValueError):
            E2ECryptoManager.decrypt_group_secret(
                encrypted_secrets_old['alice'],  # Try to use Alice's old encrypted secret
                self.users['david']
            )
        
        # Step 5: Verify secrets are different (backward secrecy)
        self.assertNotEqual(old_group_secret, new_group_secret,
                          "Old and new secrets should differ")
    
    def test_remove_member_from_group(self):
        """Test removing a member from a group."""
        # Initial group: alice, bob, charlie, david
        initial_members = ['alice', 'bob', 'charlie', 'david']
        
        # Step 1: Create initial group secret
        old_group_secret = E2ECryptoManager.generate_group_secret()
        
        # Encrypt for all initial members
        encrypted_secrets_old = {}
        for member in initial_members:
            encrypted_secrets_old[member] = E2ECryptoManager.encrypt_group_secret_for_member(
                old_group_secret, self.bundles[member]
            )
        
        # Step 2: Remove David from the group
        # CRITICAL: Generate NEW random secret (not derived/rotated)
        new_group_secret = E2ECryptoManager.generate_group_secret()
        
        # Only encrypt for remaining members (NOT David)
        remaining_members = ['alice', 'bob', 'charlie']
        encrypted_secrets_new = {}
        for member in remaining_members:
            encrypted_secrets_new[member] = E2ECryptoManager.encrypt_group_secret_for_member(
                new_group_secret, self.bundles[member]
            )
        
        # Step 3: Verify remaining members can decrypt new secret
        for member in remaining_members:
            decrypted = E2ECryptoManager.decrypt_group_secret(
                encrypted_secrets_new[member], self.users[member]
            )
            self.assertEqual(decrypted, new_group_secret,
                           f"{member} should decrypt new secret")
        
        # Step 4: Verify David cannot decrypt new secret (forward secrecy)
        # David only has the OLD encrypted secret, new one not encrypted for him
        self.assertNotIn('david', encrypted_secrets_new,
                        "David should not have new encrypted secret")
        
        # Step 5: Verify secrets are different
        self.assertNotEqual(old_group_secret, new_group_secret,
                          "Secrets should differ after member removal")
        
        # Step 6: David can still decrypt old messages (limitation)
        # This is expected - David saved old messages before removal
        decrypted_old = E2ECryptoManager.decrypt_group_secret(
            encrypted_secrets_old['david'], self.users['david']
        )
        self.assertEqual(decrypted_old, old_group_secret,
                        "David can still decrypt old messages (expected limitation)")
    
    def test_rotation_vs_regeneration(self):
        """Test difference between rotation (member add) and regeneration (member remove)."""
        original_secret = E2ECryptoManager.generate_group_secret()
        
        # Rotation: Deterministic, all members can compute
        rotated_secret, nonce = E2ECryptoManager.rotate_group_secret(
            original_secret, "member_added"
        )
        
        # Verify deterministic
        rotated_again, _ = E2ECryptoManager.rotate_group_secret(
            original_secret, "member_added", nonce
        )
        self.assertEqual(rotated_secret, rotated_again,
                        "Rotation should be deterministic")
        
        # WARNING: Rotation is NOT secure for member removal
        # Anyone with old secret can derive new secret
        # This test demonstrates the security issue
        
        # For member removal, MUST use new random secret
        new_random_secret = E2ECryptoManager.generate_group_secret()
        
        # Verify random secrets differ
        self.assertNotEqual(original_secret, new_random_secret)
        self.assertNotEqual(rotated_secret, new_random_secret)
    
    def test_multiple_member_additions(self):
        """Test adding multiple members sequentially."""
        # Start with 3 members
        members = ['alice', 'bob', 'charlie']
        
        # Initial secret
        secret1 = E2ECryptoManager.generate_group_secret()
        
        # Add David
        members.append('david')
        secret2 = E2ECryptoManager.generate_group_secret()
        
        encrypted2 = {}
        for member in members:
            encrypted2[member] = E2ECryptoManager.encrypt_group_secret_for_member(
                secret2, self.bundles[member]
            )
        
        # Verify all can decrypt
        for member in members:
            decrypted = E2ECryptoManager.decrypt_group_secret(
                encrypted2[member], self.users[member]
            )
            self.assertEqual(decrypted, secret2)
        
        # Add Eve
        members.append('eve')
        secret3 = E2ECryptoManager.generate_group_secret()
        
        encrypted3 = {}
        for member in members:
            encrypted3[member] = E2ECryptoManager.encrypt_group_secret_for_member(
                secret3, self.bundles[member]
            )
        
        # Verify all can decrypt
        for member in members:
            decrypted = E2ECryptoManager.decrypt_group_secret(
                encrypted3[member], self.users[member]
            )
            self.assertEqual(decrypted, secret3)
        
        # Verify secrets all differ
        self.assertNotEqual(secret1, secret2)
        self.assertNotEqual(secret2, secret3)
        self.assertNotEqual(secret1, secret3)
    
    def test_master_seed_consistency_after_member_change(self):
        """Test that remaining members derive same master seed after member removal."""
        # Initial group: alice, bob, charlie
        members = ['alice', 'bob', 'charlie']
        chat_id = "test_chat_123"
        nonce = E2ECryptoManager.generate_chat_nonce()
        
        # Initial secret
        group_secret = E2ECryptoManager.generate_group_secret()
        
        # All members derive master seed
        master_seeds = {}
        for member in members:
            master_seeds[member] = E2ECryptoManager.derive_group_master_seed(
                group_secret, chat_id, nonce
            )
        
        # Verify all master seeds match
        self.assertEqual(master_seeds['alice'], master_seeds['bob'])
        self.assertEqual(master_seeds['bob'], master_seeds['charlie'])
        
        # Remove charlie, generate new secret
        remaining = ['alice', 'bob']
        new_secret = E2ECryptoManager.generate_group_secret()
        
        # Remaining members derive new master seed
        new_master_seeds = {}
        for member in remaining:
            new_master_seeds[member] = E2ECryptoManager.derive_group_master_seed(
                new_secret, chat_id, nonce
            )
        
        # Verify remaining members still match
        self.assertEqual(new_master_seeds['alice'], new_master_seeds['bob'])
        
        # Verify master seeds changed
        self.assertNotEqual(master_seeds['alice'], new_master_seeds['alice'])
    
    def test_message_encryption_after_member_change(self):
        """Test message encryption/decryption after member changes."""
        members = ['alice', 'bob', 'charlie']
        chat_id = "chat_456"
        nonce = E2ECryptoManager.generate_chat_nonce()
        
        # Initial secret and master seed
        secret1 = E2ECryptoManager.generate_group_secret()
        master_seed1 = E2ECryptoManager.derive_group_master_seed(secret1, chat_id, nonce)
        
        # Initialize conversations for all members
        processors = {}
        for member in members:
            processors[member] = E2EMessageProcessor()
            processors[member].initialize_conversation(chat_id, master_seed1)
        
        # Alice sends message
        message1 = "Hello everyone!"
        encrypted1 = processors['alice'].encrypt_outbound_message(chat_id, message1, 0)
        
        # All members can decrypt
        for member in members:
            decrypted = processors[member].decrypt_inbound_message(chat_id, encrypted1)
            self.assertEqual(decrypted, message1, f"{member} should decrypt message")
        
        # Remove charlie, new secret
        remaining = ['alice', 'bob']
        secret2 = E2ECryptoManager.generate_group_secret()
        master_seed2 = E2ECryptoManager.derive_group_master_seed(secret2, chat_id, nonce)
        
        # Re-initialize for remaining members with new seed
        for member in remaining:
            processors[member].initialize_conversation(chat_id, master_seed2)
        
        # Bob sends message with new encryption
        message2 = "Charlie left the group"
        encrypted2 = processors['bob'].encrypt_outbound_message(chat_id, message2, 0)
        
        # Remaining members can decrypt
        for member in remaining:
            decrypted = processors[member].decrypt_inbound_message(chat_id, encrypted2)
            self.assertEqual(decrypted, message2, f"{member} should decrypt new message")
        
        # Charlie cannot decrypt new message (uses old seed)
        processors['charlie'].initialize_conversation(chat_id, master_seed1)
        with self.assertRaises(Exception):
            # Will fail because charlie has wrong master seed
            processors['charlie'].decrypt_inbound_message(chat_id, encrypted2)
    
    def test_ephemeral_key_reuse_for_batch_encryption(self):
        """Test reusing ephemeral key for efficient batch encryption."""
        members = ['alice', 'bob', 'charlie', 'david', 'eve']
        group_secret = E2ECryptoManager.generate_group_secret()
        
        # Generate single ephemeral key pair
        ephemeral_private = x25519.X25519PrivateKey.generate()
        ephemeral_keypair = E2EKeyPair(ephemeral_private)
        
        # Encrypt for all members using same ephemeral key
        encrypted_secrets = {}
        for member in members:
            encrypted_secrets[member] = E2ECryptoManager.encrypt_group_secret_for_member(
                group_secret, self.bundles[member], ephemeral_keypair
            )
        
        # Verify all use same ephemeral public key
        ephemeral_pubs = set()
        for member in members:
            ephemeral_pubs.add(encrypted_secrets[member]['ephemeral_public_key'])
        
        self.assertEqual(len(ephemeral_pubs), 1,
                        "All encryptions should use same ephemeral key")
        
        # Verify all members can still decrypt
        for member in members:
            decrypted = E2ECryptoManager.decrypt_group_secret(
                encrypted_secrets[member], self.users[member]
            )
            self.assertEqual(decrypted, group_secret,
                           f"{member} should decrypt with shared ephemeral key")
    
    def test_maximum_group_size(self):
        """Test encryption with maximum group size (16 members)."""
        # Create 16 test users
        large_group_users = {}
        large_group_bundles = {}
        
        for i in range(16):
            username = f"user{i:02d}"
            keypair, _ = E2ECryptoManager.derive_keypair_from_passphrase(
                f"{username}_pass", os.urandom(32)
            )
            large_group_users[username] = keypair
            large_group_bundles[username] = E2ECryptoManager.create_public_key_bundle(keypair)
        
        # Generate group secret
        group_secret = E2ECryptoManager.generate_group_secret()
        
        # Encrypt for all 16 members
        encrypted_secrets = {}
        for username in large_group_users.keys():
            encrypted_secrets[username] = E2ECryptoManager.encrypt_group_secret_for_member(
                group_secret, large_group_bundles[username]
            )
        
        # Verify all can decrypt
        for username in large_group_users.keys():
            decrypted = E2ECryptoManager.decrypt_group_secret(
                encrypted_secrets[username], large_group_users[username]
            )
            self.assertEqual(decrypted, group_secret,
                           f"{username} should decrypt in large group")
        
        # Verify master seed consistency in large group
        chat_id = "large_chat"
        nonce = E2ECryptoManager.generate_chat_nonce()
        
        master_seeds = []
        for username in large_group_users.keys():
            seed = E2ECryptoManager.derive_group_master_seed(group_secret, chat_id, nonce)
            master_seeds.append(seed)
        
        # All master seeds should be identical
        self.assertEqual(len(set(master_seeds)), 1,
                        "All members in large group should derive same master seed")


class TestEdgeCases(unittest.TestCase):
    """Test edge cases and error conditions."""
    
    def test_empty_message_encryption(self):
        """Empty message should encrypt and decrypt."""
        key = os.urandom(32)
        message = ""
        
        encrypted = E2ECryptoManager.encrypt_message(message, key)
        decrypted = E2ECryptoManager.decrypt_message(encrypted, key)
        
        self.assertEqual(message, decrypted)
    
    def test_large_message_encryption(self):
        """Large message should encrypt and decrypt."""
        key = os.urandom(32)
        message = "A" * 10000  # 10KB message
        
        encrypted = E2ECryptoManager.encrypt_message(message, key)
        decrypted = E2ECryptoManager.decrypt_message(encrypted, key)
        
        self.assertEqual(message, decrypted)
    
    def test_unicode_message_encryption(self):
        """Unicode message should encrypt and decrypt."""
        key = os.urandom(32)
        message = "Hello 世界 🌍 Привет"
        
        encrypted = E2ECryptoManager.encrypt_message(message, key)
        decrypted = E2ECryptoManager.decrypt_message(encrypted, key)
        
        self.assertEqual(message, decrypted)
    
    def test_nonce_collision_produces_different_ciphertexts(self):
        """Same message with different nonces should produce different ciphertexts."""
        key = os.urandom(32)
        message = "Test message"
        
        encrypted1 = E2ECryptoManager.encrypt_message(message, key)
        encrypted2 = E2ECryptoManager.encrypt_message(message, key)
        
        # Nonces should differ (random generation)
        self.assertNotEqual(encrypted1['nonce'], encrypted2['nonce'])
        # Ciphertexts should differ
        self.assertNotEqual(encrypted1['ciphertext'], encrypted2['ciphertext'])


def run_test_suite():
    """Run the complete test suite with detailed reporting."""
    # Create test suite
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    
    # Add all test classes
    test_classes = [
        TestKeyPairDerivation,
        TestDirectChatEncryption,
        TestGroupChatEncryption,
        TestGroupSecretRotation,
        TestMessageEncryption,
        TestConversationCrypto,
        TestMessageProcessor,
        TestEndToEndGroupChatScenario,
        TestGroupMemberManagement,
        TestEdgeCases
    ]
    
    for test_class in test_classes:
        tests = loader.loadTestsFromTestCase(test_class)
        suite.addTests(tests)
    
    # Run with verbose output
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    
    # Print summary
    print("\n" + "="*70)
    print("TEST SUITE SUMMARY")
    print("="*70)
    print(f"Tests run: {result.testsRun}")
    print(f"Successes: {result.testsRun - len(result.failures) - len(result.errors)}")
    print(f"Failures: {len(result.failures)}")
    print(f"Errors: {len(result.errors)}")
    
    if result.wasSuccessful():
        print("\n✅ ALL TESTS PASSED!")
        print("\nCryptographic Implementation Status:")
        print("  ✓ Key derivation and management")
        print("  ✓ Direct chat encryption (2-party ECDH)")
        print("  ✓ Group chat encryption (encrypted group secret)")
        print("  ✓ Message encryption with forward secrecy")
        print("  ✓ Group secret rotation")
        print("  ✓ Error handling and edge cases")
    else:
        print("\n❌ SOME TESTS FAILED")
        print("Review the output above for details.")
    
    return result.wasSuccessful()


if __name__ == '__main__':
    success = run_test_suite()
    sys.exit(0 if success else 1)
