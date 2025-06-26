# Flask Chat Application with End-to-End Encryption

A secure real-time chat application that implements **complete end-to-end encryption** ensuring only clients ever have access to plaintext messages. The server operates in zero-knowledge mode, storing and relaying only encrypted data.

## 🔐 Security Features

- **End-to-End Encryption**: Messages encrypted client-side, server never sees plaintext
- **Forward Secrecy**: Each message uses a unique key derived from an evolving key chain
- **Passphrase Recovery**: Deterministic key derivation allows users to recover access
- **Zero-Knowledge Server**: Server cannot decrypt messages even if compromised
- **Authenticated Encryption**: Protection against tampering and replay attacks

## ⚡ Technical Features

- Real-time messaging with Socket.IO
- SQLAlchemy database with encryption metadata
- Modern responsive UI with Tailwind CSS
- Web Crypto API for client-side cryptography
- Rate limiting and session management
- Scalable architecture ready for group chats

## 🚀 Quick Start

### Prerequisites
- Python 3.8+
- Modern web browser with Web Crypto API support

### Installation
1. **Clone and setup**
   ```bash
   cd flask-chat-app
   pip install cryptography flask flask-socketio flask-login flask-limiter flask-sqlalchemy
   ```

2. **Generate server key**
   ```bash
   python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())" > secret.key
   ```

3. **Start the application**
   ```bash
   python app.py
   ```

4. **Access the application**
   Open http://127.0.0.1:9090 in your browser

### First Use
1. Register a new account with username, password, and **E2E passphrase**
2. Save your E2E passphrase securely (required for account recovery)
3. Create or join conversations
4. Start chatting with complete end-to-end encryption!

## 📋 How It Works

### Registration
- Users provide a separate E2E encryption passphrase
- Client derives cryptographic keys from passphrase using secure KDF
- Public key shared with server, private key never leaves client

### Messaging
- Each conversation has a unique master seed derived from participant keys
- Message keys derived using HKDF with forward secrecy guarantees
- Messages encrypted client-side before sending to server
- Recipients decrypt messages using their derived keys

### Security Model
```
Client A: Plaintext → [Encrypt] → Server (encrypted) → [Relay] → Client B: [Decrypt] → Plaintext
```
Server never has access to plaintext at any point in the process.

## 📚 Documentation

- **[E2E Implementation Guide](E2E_IMPLEMENTATION.md)**: Detailed technical implementation
- **[Security Audit](SECURITY_AUDIT.md)**: Comprehensive security analysis

## 🔧 Development

### Testing Cryptographic Implementation
```bash
python e2e_crypto.py
```
This runs comprehensive tests of the cryptographic primitives and protocols.

### Database Schema
The application automatically creates tables with E2E encryption support:
- User public keys and passphrase salts
- Conversation nonces for key derivation
- Message counters for forward secrecy

## 🛡️ Security Considerations

### ✅ Protection Provided
- Server compromise cannot reveal message contents
- Network eavesdropping shows only encrypted data
- Forward secrecy protects past messages
- Replay attack prevention through counters

### ⚠️ User Responsibilities
- Secure storage of E2E passphrase (cannot be recovered if lost)
- Client device security (malware can access keys in memory)
- Browser security (keep browser updated)

### 🔮 Future Enhancements
- Group chat support with Signal Protocol compatibility
- Hardware security key integration
- Perfect forward secrecy with automatic key rotation
- Post-quantum cryptographic resistance

## 🏗️ Architecture

### Server-Side (Python)
- **Cryptography**: X25519, ChaCha20-Poly1305, HKDF, Scrypt
- **Framework**: Flask with SQLAlchemy and Socket.IO
- **Security**: Zero-knowledge design, encrypted storage

### Client-Side (JavaScript)
- **Web Crypto API**: ECDH P-256, AES-GCM, HKDF, PBKDF2
- **UI**: Modern responsive design with Tailwind CSS
- **Real-time**: WebSocket communication for live updates

## 📄 License

This project demonstrates secure chat implementation with end-to-end encryption. Use responsibly and ensure proper security practices in production deployments.

## 🤝 Contributing

Contributions welcome! Please review the security model and implementation details before submitting changes to cryptographic components.
