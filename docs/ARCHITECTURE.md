# Architecture

This document covers where responsibility sits between the React client and the Flask
server, and how the pieces are wired. Related documents:
* Crypto: [CRYPTOGRAPHY.md](CRYPTOGRAPHY.md).
* Key ownership: [KEY-LIFECYCLE.md](KEY-LIFECYCLE.md).
* Delivery model and shared browsers:
  [CLIENT-DELIVERY-AND-SHARED-BROWSERS.md](CLIENT-DELIVERY-AND-SHARED-BROWSERS.md).

Contents
1. [System shape](#1-system-shape)
2. [Responsibility split](#2-responsibility-split)
3. [Flows](#3-flows)
4. [Why the server renders nothing](#4-why-the-server-renders-nothing)
5. [Server as an ordered, opaque store](#5-server-as-an-ordered-opaque-store)
6. [Routes and headers](#6-routes-and-headers)
7. [Database and test data](#7-database-and-test-data)
8. [Realtime layer](#8-realtime-layer)
9. [Client modules and state](#9-client-modules-and-state)

---

## 1. System shape

```
┌──────────────────────── Browser tab ─────────────────────┐
│ React SPA                                                 │
│   AuthContext (session) · CryptoContext (unlock, prompt) │
│   CryptoManager ── the ONLY code touching keys           │
│     ├ identity (memory) · keystore (wrapped seeds, IDB)  │
│     ├ GroupSession per conversation (TBGDH v2)           │
│     └ decrypt worker (optional)                          │
│   services/api.js (REST) · services/socket.js            │
│   window.cryptoStatus (read-only diagnostics)            │
└──────────────┬───────────────────────┬───────────────────┘
               │ JSON (cookie)          │ Socket.IO (notifications)
┌──────────────▼───────────────────────▼───────────────────┐
│ Flask app.py · ChatDatabase (db_management.py) · SQLite   │
│ data-free SPA shell · CSP and security headers            │
└───────────────────────────────────────────────────────────┘
```

## 2. Responsibility split

| Concern | Client | Server |
|---|:-:|:-:|
| Password auth, sessions | | ✔ |
| Passphrase, seed, all private keys, wrapped seed cache | ✔ | |
| Public keys, pre-key records | author | store / serve |
| OTPK single use | | ✔ |
| Conversation creator | binds in tree (`owner`) | records (`creator_id`) |
| Membership changes | creator builds signed commits | verifies, enforces creator rule, mirrors |
| Direct/group label | from member count | from member count |
| Encrypt, decrypt, sign, verify | ✔ | |
| Ordering (`seq`, epochs) | | ✔ |
| Previews | decrypt lazily | last message only |

## 3. Flows

### 3.1 Registration

1. `buildRegistrationMaterial(passphrase)` produces the identity and the public payload.
2. `POST /register` stores everything in one transaction. On failure the error
   distinguishes "exists" from "server error".
3. `adoptIdentity(username, identity, { password })` writes the password-wrapped seed
   and the tab session.
4. `POST /login`.

### 3.2 Login and reload

1. `LoginPage` logs in, then starts `initialize(username, { password })` (not awaited).
2. The manager tries, in order:
   * this tab's session copy;
   * the password-wrapped seed;
   * the passphrase prompt (retry on mismatch).
3. It rewraps and opens a tab session as needed.
4. Reload uses the tab session.
5. Logout closes all session copies. "Logout & forget this device" removes everything.

### 3.3 Chat list

1. `GET /api/chats` returns summaries including `creator` and the last message.
2. `previewLastMessage`:
   * calls `ensureConversation` (chat metadata plus the epoch log);
   * then `openLive` on the last envelope.

### 3.4 Opening a conversation

1. `loadChat`:
   * `GET /api/chat/<id>`;
   * sync the epoch log under the per-conversation lock;
   * note own messages (counter recovery).
2. Bootstrapping epoch 0:
   * if there are no epochs and I am the creator, bootstrap;
   * otherwise status `empty`.
3. If my leaf is a pre-key leaf, commit an `update`.
4. `openBatch` via the worker. Messages with `EPOCH_UNAVAILABLE` are hidden behind
   `#history-boundary-notice`.

### 3.5 Sending and receiving

* **Sending:** `seal` → `POST /api/send_message` → server assigns `seq` → `new_message`
  to the room.
* **Receiving:** `openLive` syncs once if the message's epoch is newer than the local
  one.

### 3.6 Creating a conversation

1. `createChat(recipients)` calls `POST /api/create_chat`:
   * the caller becomes creator;
   * two participants reuse an existing direct chat.
2. `ensureConversation` bootstraps epoch 0 (claims pre-keys, `create` commit) if the
   caller is the creator.

### 3.7 Membership, promotion, demotion (creator only)

1. `addMember` / `removeMember`:
   * are refused client-side (`NOT_CREATOR`) for non-creators;
   * otherwise claim a leaf (add only), then `doCommit` under the lock.
2. `POST /api/chat/<id>/commit`:
   * the server verifies and mirrors membership;
   * recomputes `is_group_chat`;
   * emits `chat_epoch`;
   * ejects and notifies a removed member.
3. An add to a 2-member conversation is a **promotion** with a history boundary.
   Removing down to 2 is a **demotion**.
4. A 409 triggers sync and retry (≤ 3).

## 4. Why the server renders nothing

The shell carries no data; plaintext never exists server-side. See
CLIENT-DELIVERY-AND-SHARED-BROWSERS §1 for the comparison with other delivery models.

## 5. Server as an ordered, opaque store

| Object | Guarantee |
|---|---|
| Messages | `seq` unique per chat; envelope ≤ 16 KB; `kind=="tbgdh"` and sender checked; immutable |
| Commits | epoch CAS; creator rule; signature verified; body verbatim; ≤ 128 KB |
| Membership | only mutated by `commitEpoch` (or creation); 2–16 members |
| Pre-keys | SPK ids strictly increasing (last 3 kept); OTPK claimed once |

## 6. Routes and headers

| Route | Check | Notes |
|---|---|---|
| `POST /login`, `POST /register` | rate 60/min (disabled in test mode) | |
| `GET/POST /logout`, `GET /api/session`, `GET /api/health` | | `health` reports `test_mode` |
| `GET /api/e2e/passphrase_salt/<u>`, `GET /api/e2e/prekey_status/<u>` | self | |
| `GET /api/e2e/public_key/<u>` | login | no OTPK |
| `POST /api/e2e/claim_prekey/<u>` | login | one OTPK, marked claimed |
| `POST /api/e2e/prekeys` | self | |
| `GET /api/chats` | login | summaries |
| `GET /api/chat/<id>?messages=0\|1` | participant | includes `creator`, `current_epoch` |
| `POST /api/create_chat` | login | caller = creator; returns `created` |
| `POST /api/update_chat_name` | participant | groups only |
| `POST /api/send_message` | participant | envelope shape/size |
| `GET /api/chat/<id>/epochs`, `POST /api/chat/<id>/commit` | participant | TBGDH §9 |

Every response carries:
* CSP: `script-src 'self'`, `style-src 'self'`, `connect-src` = self plus this host's
  `ws`/`wss`, `frame-ancestors 'none'`, …;
* `X-Content-Type-Options`, `Referrer-Policy`, `X-Frame-Options`.

The session cookie is `HttpOnly` and `SameSite=Lax`. `SECRET_KEY` is persisted in
`secret.key`.

## 7. Database and test data

```
users                     id, username, password, timezone, created_at, passphrase_salt, identity_key, signing_key
signed_prekeys            user_id, key_id, public_key, signature, created_at
onetime_prekeys           user_id, key_id, public_key, signature, claimed_by, claimed_at
conversations             id, name, is_group_chat (derived), creator_id, created_at, last_message_at
conversation_participants (conversation_id, user_id), joined_at
messages                  id, conversation_id, sender_id, seq, envelope, timestamp
group_epochs              conversation_id, epoch, committer_id, commit_type, target_id, body, signature, created_at
```

**Schema creation.** The server runs `db.create_all()` on every start. This is
idempotent and never drops data.

**Resets** (`reset_db.py`):

| Command | Affects | Mode | Used by |
|---|---|---|---|
| `python reset_db.py --test` | **only** `instance/test_chat_database.db` (hard-coded) | drops all tables, then recreates the schema (no file deletion, so it works while the server has the file open) | Playwright `globalSetup` |
| `python reset_db.py --main` | the real database | interactive: requires a terminal and typing the file name | manual only |

**Guarding the E2E run.**
* `globalSetup` refuses to run if a server on :9090 reports `test_mode: false`.
* Rate limiting is disabled with `--test_db`.

**Cleaning.** `npm run clean` (`scripts/clean.mjs`) removes build and test artefacts:
* `static/dist`, coverage, Playwright reports and results;
* Vite/Vitest caches, `__pycache__`, `app.log`;
* the test database files.

It skips files in use.

## 8. Realtime layer

| Event | Scope | Payload |
|---|---|---|
| `new_message` | room | full message |
| `chat_epoch` | room | `{epoch, committer, type, target, kind}` |
| `removed_from_chat` | removed user's socket | `{chat_id}` |
| `added_to_chat` | added user's socket | `{chat_id}` |
| `chat_renamed` | room | name |
| `user_status_change` | broadcast | presence |

## 9. Client modules and state

* **`CryptoManager`** (`src/crypto/manager`) is the only writer of crypto state.
  * API: `initialize`, `adoptIdentity`, `signOut`, `loadChat`, `ensureConversation`,
    `createChat`, `addMember`, `removeMember`, `refreshOwnLeaf`, `handleEpochEvent`,
    `seal`, `open`, `openLive`, `openBatch`, `previewLastMessage`.
  * Views: `{kind, status, creator, isCreator, participants, epoch, members, error}`.
  * Statuses: `ready`, `empty` (waiting for creator), `removed`, `error`.
* **Error codes:** `FORBIDDEN`, `NOT_CREATOR`, `NOT_LOADED`, `NOT_READY`, `REMOVED`,
  `STATE`, `CONFLICT`, `ENVELOPE`, `EPOCH_UNAVAILABLE`, `COMMIT`.
* **Serialisation:** per-conversation sync/commit work runs under `withLock`.
* **Diagnostics:** `window.cryptoStatus` is read-only (no secrets, no seal/open).
* **Load cost:** O(#commits) per conversation; there is no local state cache.