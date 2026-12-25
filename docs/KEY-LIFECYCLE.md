# Key Lifecycle, Ownership and Security Boundaries

This document is normative for the implementation in `src/crypto/`, `app.py` and
`db_management.py`. Every item names the code that implements it.

Contents
1. [Key material catalogue](#1-key-material-catalogue)
2. [Client-side storage policy](#2-client-side-storage-policy)
3. [Ownership: client vs. server](#3-ownership-client-vs-server)
4. [Security boundaries](#4-security-boundaries)
5. [Synchronisation events](#5-synchronisation-events)
6. [Recovery matrix](#6-recovery-matrix)

---

## 1. Key material catalogue

Notation: `HKDF(ikm, label, ctx)` is `primitives/kdf.derive` (HKDF-SHA256, info =
`"E2E-v2|<label>|<ctx>"`). All keys are 32 bytes unless stated.

| Material | Derived / generated | Owner | Stored | Shared with | Rotation | Recovery | Revocation |
|---|---|---|---|---|---|---|---|
| **Passphrase** | user memory | user | **never** | nobody | never | none | n/a |
| **Passphrase salt** (32 B) | `identity.generatePassphraseSalt` | client generates, server stores | `users.passphrase_salt` | its owner only | never | server | n/a |
| **Identity seed** | `PBKDF2-SHA512(passphrase, salt, 100 000)` | client | memory; **wrapped** copies in IndexedDB (§2) | nobody | never | re-derive from passphrase | "forget this device" |
| **Identity DH key** (X25519) | `HKDF(seed,"IdentityDH")` | client | memory | public half: `users.identity_key` | never | from seed | n/a |
| **Signing key** (Ed25519) | `HKDF(seed,"IdentitySig")` | client | memory | public half: `users.signing_key` | never | from seed | n/a |
| **Pre-key root** | `HKDF(seed,"PreKeyRoot")` | client | memory | nobody | never | from seed | n/a |
| **Signed pre-key** SPK(id) | `X25519(HKDF(preKeyRoot,"SignedPreKey",id))`, signed | client derives; server distributes | public record (`signed_prekeys`, last 3) | any logged-in user | every 7 days (`PREKEY_POLICY`), id strictly increasing | seed + id | older ids remain derivable |
| **One-time pre-key** OTPK(id) | `X25519(HKDF(preKeyRoot,"OneTimePreKey",id))`, signed | client derives; **server hands out each once** (`claimPreKeyBundle`) | public record (`onetime_prekeys.claimed_by`) | the one claimer | batch of 20 when unclaimed < 8 | seed + id (id is in the leaf record) | replaced by the member's first `update` commit |
| **Leaf / path secrets** | random 32 B per commit; `path[i+1]=HKDF(path[i],"PathSecret")` | committer; recipients learn their level | memory; committer's leaf secret recoverable from `selfEncap` | encapsulated to copath resolution | every commit | replay commit log | blanked by add/remove |
| **Node key pairs** | `X25519(HKDF(pathSecret,"NodeSecret"))` | members below the node | memory | public in commit `path.nodes` | every commit touching the node | replay | blanked |
| **Epoch secret** e | `HKDF(rootPathSecret,"EpochSecret","chatId:e")` | members of epoch e | memory | implicit | every commit | replay + history chain | removed members never learn later epochs |
| **History wrap** | `AEAD(HKDF(epoch_e,"HistoryKey"), epoch_{e-1})`; absent at a history boundary | committer | inside commit body (server) | members of e | per commit | n/a | n/a |
| **Message key** | `HKDF(epoch_e,"GroupMessage","chatId:e:sender:counter")` | client | never | members of e | per message | recompute | n/a |
| **Password wrapping key** | `HKDF(PBKDF2-SHA512(login password, 16-B salt, 100 000),"SeedWrap",user)` | client | never (re-derived at login) | nobody | every login rewrap | login password | "forget this device" |
| **Tab unlock key** | random 32 B per tab session | client | `sessionStorage` (`e2e_unlock:<user>`) | nobody | per login / per tab | n/a | logout, tab closure |

Every conversation uses this material. A direct chat is a 2-member conversation;
there is no separate direct-chat scheme and no server-generated chat nonce.

## 2. Client-side storage policy

Implementation: `src/crypto/keystore/keystore.js`; orchestration: `CryptoManager.initialize / adoptIdentity / signOut`.

| Record | Contents | Created | Removed |
|---|---|---|---|
| IndexedDB `<user>:seed-password` | seed, AEAD under the password wrapping key | registration; any passphrase login that supplied the password | "forget this device"; replaced when stale |
| IndexedDB `<user>:seed-session:<tab>` | seed, AEAD under the tab unlock key | every unlock that did not come from this tab's session | logout (all tabs of the user); replaced per tab |
| `sessionStorage` `e2e_unlock:<user>` | `{ tab, key }` | with the session record | logout, "forget", tab closure |

Unlock order at initialisation:
1. This tab's session copy (reload, no prompt).
2. The password-wrapped copy, if the login password is available (login, no prompt).
3. Otherwise, a passphrase prompt.

The passphrase and the login password are never stored. No record contains an
unwrapped seed. Records of older versions holding plaintext (`e2e-crypto-store`
database, `<user>:identity-seed`) are deleted by `purgeLegacyStorage`.

Group state (tree, epoch secrets) and pre-key private halves are never stored.
They are re-derived or replayed. Shared-browser analysis:
[CLIENT-DELIVERY-AND-SHARED-BROWSERS.md §2](CLIENT-DELIVERY-AND-SHARED-BROWSERS.md#2-two-users-one-browser).

## 3. Ownership: client vs. server

| Concern | Owner | Implementation |
|---|---|---|
| Authentication (password) | server | `app.login`, werkzeug hashes |
| All private key material | client | `src/crypto/*` |
| Public key directory | server stores, client authors | `GET /api/e2e/public_key`, `POST /api/e2e/prekeys` |
| One-time pre-key single use | **server**: its only active crypto duty | `POST /api/e2e/claim_prekey/<u>` |
| Pre-key signatures | client signs and verifies | `CryptoManager.claimLeafFor` |
| Conversation creator | server records (`conversations.creator_id`); crypto binds it (`tree.owner`, set by epoch 0) | `createConversation`, `applyStructure` |
| Membership authority | **creator only** (add/remove); anyone may `update` | `applyStructure`, `ChatDatabase.commitEpoch` |
| Direct vs. group label | derived from member count (2 vs. ≥ 3) on server and client | `commitEpoch`, `GroupSession.kind` |
| Message ordering | server (`messages.seq`) | `appendMessage` |
| Epoch ordering | server compare-and-set (409 on mismatch) | `commitEpoch` |
| Commit authorisation | server verifies the signature + rules; **clients verify independently** | `app.commit_epoch`, `applyCommit` |
| Realtime fan-out | server | socket events (§5) |

## 4. Security boundaries

1. **Passphrase → seed.** Anyone with the salt and the public identity keys can guess
   offline at one PBKDF2-100k per guess. Pre-keys add no faster test
   (CRYPTOGRAPHY §3.3).
2. **Login password → cached seed (local).** Anyone with the browser profile after
   logout can guess the login password at one PBKDF2-100k per guess.
3. **Key directory (TOFU).** `create` commits are cross-checked against the directory
   and against the server's creator label. Later commits are verified against keys in
   the tree.
4. **Commit log integrity.** Commits are signed and carry the resulting tree hash.
   Derived node keys must match the published ones. Invalid commits mark the
   conversation `error`.
5. **Creator authority.** The creator decides membership, but holds no cryptographic
   advantage over message content. It cannot be removed, and there is no ownership
   transfer.
6. **Server as relay.** The server sees who talks to whom, when, sizes, membership,
   creators, group names, epochs and committers, and presence. It never sees
   plaintext or a secret.
7. **History boundaries.** Promotion of a direct chat hides the prior 1:1 *content*
   from newcomers. Message *metadata* (counts, times, senders) is still visible to
   them in the message list.

## 5. Synchronisation events

| Event | Carries | Client reaction |
|---|---|---|
| `new_message` (room) | `{id, seq, sender, envelope, timestamp}` | `openLive` (syncs once if the envelope's epoch is newer), append |
| `chat_epoch` (room) | `{chat_id, epoch, committer, type, target, kind}` | `handleEpochEvent` → `GET /api/chat/<id>/epochs?since=` → apply |
| `removed_from_chat` (removed user's socket, after `leave_room`) | `{chat_id}` | forget the conversation, show banner |
| `added_to_chat` (added user's socket) | `{chat_id}` | appears on next chat-list load |
| `chat_renamed` (room) | new name | update header |
| `user_status_change` (broadcast) | presence | unused by UI |

REST is the source of truth; events are hints. Per-conversation work is serialised
(`withLock`) so a commit is never applied twice.

## 6. Recovery matrix

| Lost | Recoverable? | How |
|---|---|---|
| Browser profile / device | yes | passphrase → seed → identity → pre-keys; every conversation from its commit log |
| Login password (but passphrase known) | yes | server-side reset does not exist yet; the cached seed is unwrapped only by the password, but the passphrase prompt always works |
| Passphrase | **no** | nothing can be re-derived |
| Server database | no history; accounts must be re-registered (salt lost) | n/a |