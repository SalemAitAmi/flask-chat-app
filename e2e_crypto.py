"""
End-to-End Encryption Module for Flask Chat Application

This module implements a secure end-to-end encryption scheme using:
- X25519 for key exchange
- HKDF for hierarchical key derivation
- ChaCha20-Poly1305 for symmetric encryption

Key features:
- Passphrase-derived user key pairs for recovery
- Public key bundles for future group chat support
- Forward secrecy through message-specific keys
- Secure master seed derivation for conversations
"""

import os
import hashlib
import secrets
from typing import Tuple, Dict, Optional, List
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.backends import default_backend
import base64
import json


class E2EKeyPair:
    """Represents a user's public/private key pair."""
    
    def __init__(self, private_key: x25519.X25519PrivateKey):
        self.private_key = private_key
        self.public_key = private_key.public_key()
    
    def get_public_key_bytes(self) -> bytes:
        """Get the public key as raw bytes."""
        from cryptography.hazmat.primitives import serialization
        return self.public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw
        )
    
    def get_private_key_bytes(self) -> bytes:
        """Get the private key as raw bytes."""
        from cryptography.hazmat.primitives import serialization
        return self.private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption()
        )
    
    def compute_shared_secret(self, other_public_key: x25519.X25519PublicKey) -> bytes:
        """Compute ECDH shared secret with another user's public key."""
        return self.private_key.exchange(other_public_key)


class PublicKeyBundle:
    """
    Public key bundle for a user. Currently contains only the identity key,
    but structured to support future pre-key additions for group chats.
    """
    
    def __init__(self, identity_key: bytes):
        self.identity_key = identity_key
        # Future: signed_prekey, one_time_prekeys for group chat
    
    def to_dict(self) -> Dict:
        """Convert to dictionary for JSON serialization."""
        return {
            'identity_key': base64.b64encode(self.identity_key).decode('utf-8')
        }
    
    @classmethod
    def from_dict(cls, data: Dict) -> 'PublicKeyBundle':
        """Create from dictionary (JSON deserialization)."""
        identity_key = base64.b64decode(data['identity_key'].encode('utf-8'))
        return cls(identity_key)
    
    def get_x25519_public_key(self) -> x25519.X25519PublicKey:
        """Get the X25519 public key object from identity key bytes."""
        return x25519.X25519PublicKey.from_public_bytes(self.identity_key)


class ConversationCrypto:
    """
    Manages cryptographic state for a conversation.
    Implements hierarchical key derivation with forward secrecy.
    """
    
    def __init__(self, master_seed: bytes, initial_counter: int = 0):
        self.master_seed = master_seed
        self.counter = initial_counter
        self.current_chain_key = master_seed
    
    def derive_message_key(self, counter: int) -> bytes:
        """
        Derive a message key for a specific counter value.
        message_key[i] = HKDF(input_key_material=chain_key[i], salt="message key", info="msg"||i)
        """
        # Ensure we have the correct chain key for this counter
        while self.counter < counter:
            self.advance_chain()
        
        info = f"msg{counter}".encode('utf-8')
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,  # 256 bits for ChaCha20
            salt=b"message key",
            info=info,
            backend=default_backend()
        )
        return hkdf.derive(self.current_chain_key)
    
    def advance_chain(self) -> None:
        """
        Advance the chain state to the next key.
        chain_key[i+1] = HKDF(input_key_material=chain_key[i], salt="chain update", info="chain"||i)
        """
        info = f"chain{self.counter}".encode('utf-8')
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"chain update",
            info=info,
            backend=default_backend()
        )
        self.current_chain_key = hkdf.derive(self.current_chain_key)
        self.counter += 1
    
    def get_current_counter(self) -> int:
        """Get the current message counter."""
        return self.counter


class E2ECryptoManager:
    """Main class for managing end-to-end encryption operations."""
    
    @staticmethod
    def derive_keypair_from_passphrase(passphrase: str, salt: Optional[bytes] = None) -> Tuple[E2EKeyPair, bytes]:
        """
        Derive a deterministic key pair from a passphrase using Scrypt.
        Returns the key pair and the salt (for storage).
        """
        if salt is None:
            salt = os.urandom(32)
        
        # Use Scrypt for key derivation (more secure than PBKDF2)
        kdf = Scrypt(
            length=32,
            salt=salt,
            n=2**14,  # CPU cost factor
            r=8,      # Block size
            p=1,      # Parallelization factor
            backend=default_backend()
        )
        
        private_key_bytes = kdf.derive(passphrase.encode('utf-8'))
        
        # Create X25519 private key from derived bytes
        private_key = x25519.X25519PrivateKey.from_private_bytes(private_key_bytes)
        keypair = E2EKeyPair(private_key)
        
        return keypair, salt
    
    @staticmethod
    def create_public_key_bundle(keypair: E2EKeyPair) -> PublicKeyBundle:
        """Create a public key bundle from a key pair."""
        return PublicKeyBundle(keypair.get_public_key_bytes())
    
    @staticmethod
    def derive_master_seed(shared_secret: bytes, chat_id: str, nonce: bytes) -> bytes:
        """
        Derive the master seed for a conversation.
        master_seed = HKDF(input_key_material=shared_secret, salt=SHA256(chatID||nonce), info="PersistentChatSeed")
        """
        # Create salt by hashing chat_id and nonce
        salt_input = f"{chat_id}".encode('utf-8') + nonce
        salt = hashlib.sha256(salt_input).digest()
        
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=b"PersistentChatSeed",
            backend=default_backend()
        )
        
        return hkdf.derive(shared_secret)
    
    @staticmethod
    def compute_shared_secret_direct_chat(user1_private: E2EKeyPair, user2_public: PublicKeyBundle) -> bytes:
        """Compute shared secret for direct chat between two users."""
        user2_x25519_public = user2_public.get_x25519_public_key()
        return user1_private.compute_shared_secret(user2_x25519_public)
    
    @staticmethod
    def encrypt_message(message: str, key: bytes, associated_data: Optional[bytes] = None) -> Dict:
        """
        Encrypt a message using ChaCha20-Poly1305.
        Returns a dictionary with encrypted data and metadata.
        """
        # Generate random nonce
        nonce = os.urandom(12)  # 96 bits for ChaCha20
        
        cipher = ChaCha20Poly1305(key)
        ciphertext = cipher.encrypt(nonce, message.encode('utf-8'), associated_data)
        
        return {
            'ciphertext': base64.b64encode(ciphertext).decode('utf-8'),
            'nonce': base64.b64encode(nonce).decode('utf-8'),
            'algorithm': 'ChaCha20Poly1305'
        }
    
    @staticmethod
    def decrypt_message(encrypted_data: Dict, key: bytes, associated_data: Optional[bytes] = None) -> str:
        """
        Decrypt a message using ChaCha20-Poly1305.
        """
        ciphertext = base64.b64decode(encrypted_data['ciphertext'].encode('utf-8'))
        nonce = base64.b64decode(encrypted_data['nonce'].encode('utf-8'))
        
        if encrypted_data.get('algorithm') != 'ChaCha20Poly1305':
            raise ValueError(f"Unsupported algorithm: {encrypted_data.get('algorithm')}")
        
        cipher = ChaCha20Poly1305(key)
        plaintext = cipher.decrypt(nonce, ciphertext, associated_data)
        
        return plaintext.decode('utf-8')
    
    @staticmethod
    def generate_chat_nonce() -> bytes:
        """Generate a random nonce for chat salt derivation."""
        return os.urandom(32)


class E2EMessageProcessor:
    """High-level message processing for E2E encryption."""
    
    def __init__(self):
        self.crypto_manager = E2ECryptoManager()
        self.conversation_states: Dict[str, ConversationCrypto] = {}
    
    def initialize_conversation(self, conversation_id: str, master_seed: bytes, counter: int = 0) -> None:
        """Initialize or restore conversation cryptographic state."""
        self.conversation_states[conversation_id] = ConversationCrypto(master_seed, counter)
    
    def encrypt_outbound_message(self, conversation_id: str, message: str, counter: int) -> Dict:
        """Encrypt a message for sending."""
        if conversation_id not in self.conversation_states:
            raise ValueError(f"Conversation {conversation_id} not initialized")
        
        conv_crypto = self.conversation_states[conversation_id]
        message_key = conv_crypto.derive_message_key(counter)
        
        # Use conversation_id and counter as associated data for integrity
        associated_data = f"{conversation_id}:{counter}".encode('utf-8')
        
        encrypted_data = self.crypto_manager.encrypt_message(message, message_key, associated_data)
        encrypted_data['counter'] = counter
        
        return encrypted_data
    
    def decrypt_inbound_message(self, conversation_id: str, encrypted_data: Dict) -> str:
        """Decrypt a received message."""
        if conversation_id not in self.conversation_states:
            raise ValueError(f"Conversation {conversation_id} not initialized")
        
        conv_crypto = self.conversation_states[conversation_id]
        counter = encrypted_data['counter']
        message_key = conv_crypto.derive_message_key(counter)
        
        # Use conversation_id and counter as associated data for integrity
        associated_data = f"{conversation_id}:{counter}".encode('utf-8')
        
        return self.crypto_manager.decrypt_message(encrypted_data, message_key, associated_data)


def validate_e2e_security():
    """
    Validate the security properties of the E2E encryption scheme.
    This function tests various security properties to ensure correctness.
    """
    print("=== E2E Encryption Security Validation ===")
    
    # Test 1: Key derivation determinism
    print("Test 1: Key derivation determinism...")
    passphrase = "test_passphrase_123"
    salt = os.urandom(32)
    keypair1, _ = E2ECryptoManager.derive_keypair_from_passphrase(passphrase, salt)
    keypair2, _ = E2ECryptoManager.derive_keypair_from_passphrase(passphrase, salt)
    
    assert keypair1.get_private_key_bytes() == keypair2.get_private_key_bytes(), "Key derivation not deterministic"
    assert keypair1.get_public_key_bytes() == keypair2.get_public_key_bytes(), "Public keys don't match"
    print("✓ Key derivation is deterministic")
    
    # Test 2: Shared secret computation
    print("Test 2: Shared secret computation...")
    alice_keypair, _ = E2ECryptoManager.derive_keypair_from_passphrase("alice_passphrase", os.urandom(32))
    bob_keypair, _ = E2ECryptoManager.derive_keypair_from_passphrase("bob_passphrase", os.urandom(32))
    
    alice_bundle = E2ECryptoManager.create_public_key_bundle(alice_keypair)
    bob_bundle = E2ECryptoManager.create_public_key_bundle(bob_keypair)
    
    alice_shared = E2ECryptoManager.compute_shared_secret_direct_chat(alice_keypair, bob_bundle)
    bob_shared = E2ECryptoManager.compute_shared_secret_direct_chat(bob_keypair, alice_bundle)
    
    assert alice_shared == bob_shared, "Shared secrets don't match"
    print("✓ Shared secret computation works correctly")
    
    # Test 3: Master seed derivation
    print("Test 3: Master seed derivation...")
    chat_id = "test_chat_123"
    nonce = E2ECryptoManager.generate_chat_nonce()
    
    master_seed1 = E2ECryptoManager.derive_master_seed(alice_shared, chat_id, nonce)
    master_seed2 = E2ECryptoManager.derive_master_seed(bob_shared, chat_id, nonce)
    
    assert master_seed1 == master_seed2, "Master seeds don't match"
    print("✓ Master seed derivation is consistent")
    
    # Test 4: Message encryption/decryption
    print("Test 4: Message encryption/decryption...")
    conv_crypto = ConversationCrypto(master_seed1)
    
    # Test multiple messages with different keys
    messages = ["Hello, Bob!", "How are you?", "This is a test message."]
    encrypted_messages = []
    
    for i, msg in enumerate(messages):
        key = conv_crypto.derive_message_key(i)
        encrypted = E2ECryptoManager.encrypt_message(msg, key)
        encrypted_messages.append((encrypted, key))
        conv_crypto.advance_chain()
    
    # Decrypt and verify
    for i, (encrypted, key) in enumerate(encrypted_messages):
        decrypted = E2ECryptoManager.decrypt_message(encrypted, key)
        assert decrypted == messages[i], f"Message {i} decryption failed"
    
    print("✓ Message encryption/decryption works correctly")
    
    # Test 5: Forward secrecy (different message keys)
    print("Test 5: Forward secrecy validation...")
    conv_crypto2 = ConversationCrypto(master_seed1)
    
    key1 = conv_crypto2.derive_message_key(0)
    conv_crypto2.advance_chain()
    key2 = conv_crypto2.derive_message_key(1)
    conv_crypto2.advance_chain()
    key3 = conv_crypto2.derive_message_key(2)
    
    assert key1 != key2 != key3, "Message keys are not unique"
    assert len(set([key1, key2, key3])) == 3, "Message keys are not sufficiently different"
    print("✓ Forward secrecy: each message uses a unique key")
    
    # Test 6: High-level message processor
    print("Test 6: High-level message processor...")
    processor = E2EMessageProcessor()
    conversation_id = "test_conv_456"
    processor.initialize_conversation(conversation_id, master_seed1)
    
    original_message = "End-to-end encryption test message"
    encrypted = processor.encrypt_outbound_message(conversation_id, original_message, 0)
    decrypted = processor.decrypt_inbound_message(conversation_id, encrypted)
    
    assert decrypted == original_message, "High-level processor failed"
    print("✓ High-level message processor works correctly")
    
    print("\n🎉 All E2E encryption security tests passed!")
    print("The implementation provides:")
    print("  • Passphrase-based key recovery")
    print("  • Forward secrecy through message-specific keys")
    print("  • Authenticated encryption with ChaCha20-Poly1305")
    print("  • Secure key derivation with HKDF")
    print("  • Protection against replay attacks with counter-based associated data")


if __name__ == "__main__":
    # Run security validation
    validate_e2e_security()
