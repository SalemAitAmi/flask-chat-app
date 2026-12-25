# Secure Chat (E2E) — Flask + React

A self-hosted chat application whose defining feature is a **custom, client-side
end-to-end encryption scheme**.

The Flask server:
* authenticates users;
* stores public key material and opaque ciphertext;
* orders events and routes messages.

It never holds a decryption key. Its only active cryptographic role is handing out
one-time pre-keys.

Every conversation, direct or group, uses **TBGDH v2**, a TreeKEM-style ratchet tree
(`src/crypto/group/`). A direct chat is a 2-member conversation:
* its creator can **promote** it to a group by adding people;
* the creator can **demote** a group back to a direct chat by removing people.

## Documentation index

| Document | What it covers |
|----------|----------------|
| [docs/CRYPTOGRAPHY.md](docs/CRYPTOGRAPHY.md) | Threat model, primitives, identity and pre-keys, why one protocol for all conversations, properties and trade-offs |
| [docs/TBGDH-PROTOCOL.md](docs/TBGDH-PROTOCOL.md) | Protocol specification: tree, owner rule, commits, path secrets, epoch chain and history boundaries, message format, server rules, lifecycle |
| [docs/KEY-LIFECYCLE.md](docs/KEY-LIFECYCLE.md) | Every key: derivation, owner, storage, sharing, rotation, recovery; client storage policy; security boundaries; sync events |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Responsibility split, flows, routes and headers, database and test resets, realtime layer, client modules |
| [docs/CLIENT-DELIVERY-AND-SHARED-BROWSERS.md](docs/CLIENT-DELIVERY-AND-SHARED-BROWSERS.md) | SPA vs. other delivery models; what two users sharing one browser can and cannot obtain from each other |

**Rule:** these documents describe what the code *does*. Behaviour changes and
document changes land together.

## Features

- **E2E passphrase, registered separately from the login password.**
  - It never leaves the browser, and all keys derive from it.
  - Everything is recoverable on any device.
  - The cached seed is stored only wrapped: under the login password, and per tab for
    reloads.
- **Direct and group conversations (2–16 members) on one protocol.**
  - They can be created while other members are offline.
- **Creator-managed membership.**
  - Only the creator adds or removes members.
  - Removed members are cryptographically evicted.
  - Group additions read history; a promoted direct chat hides its 1:1 history from
    newcomers.
- **Signatures verified by clients.** Pre-keys, commits and messages are Ed25519-signed.
- **"Logout & forget this device"** for shared computers.
- **CSP and security headers.** Realtime via Socket.IO, lazy previews, worker batch
  decryption.

## Getting started

```bash
python -m venv .venv && source .venv/bin/activate    # Windows: .venv\Scripts\activate
pip install -r requirements.txt
npm install
npm run build
python app.py                                          # http://127.0.0.1:9090
```

* The schema is created automatically on start.
* After upgrading from an older version, reset the dev database once with
  `python reset_db.py --main` (interactive).

## Testing

```bash
npm test                     # Vitest unit tests — tests/unit/<area>/*.test.js
npm run test:unit:crypto     # primitives, identity, group protocol
npm run test:unit:manager    # manager (over an in-memory server), keystore, workers
npm run test:e2e             # Playwright: auth → direct-chat → group-chat
npm run test:reset-db        # python reset_db.py --test (drops/recreates tables of the TEST db only)
npm run clean                # remove all build and test artefacts
```

**Playwright setup:**
- Playwright starts `python app.py --test_db` itself.
- `globalSetup` refuses to run against a server on :9090 that is not in test mode.
- `globalSetup` then resets the test database **by dropping tables**, not by deleting
  the file, so it works while the server holds it open (Windows).
- Set `PYTHON` if your interpreter is not `python`.

**Unit tests:**
- The crypto manager is tested against `tests/helpers/unit/fake-server.js`, so
  multi-user flows run without a browser. These include promotion/demotion, creator
  rules and conflicts.

## Known limitations

| # | Limitation | Discussed in |
|---|-----------|--------------|
| 1 | TOFU key directory; no fingerprints | CRYPTOGRAPHY §1 |
| 2 | No forward secrecy; no deniability (messages signed) | CRYPTOGRAPHY §4, §7 |
| 3 | Passphrase strength is the root of security; the login password protects the local cache | KEY-LIFECYCLE §4 |
| 4 | No isolation guarantee between users of one browser profile | CLIENT-DELIVERY-AND-SHARED-BROWSERS §2 |
| 5 | Metadata visible to the server; promoted newcomers see that earlier messages exist | KEY-LIFECYCLE §4 |
| 6 | Creator cannot leave or transfer ownership | TBGDH-PROTOCOL §10 |
| 7 | Conversation state replayed on every load | ARCHITECTURE §9 |
| 8 | SQLite + threading server: development deployment only | ARCHITECTURE §7 |