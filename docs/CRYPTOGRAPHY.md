# Cryptographic Considerations

This document describes the scheme **as implemented** in `src/crypto/`, its properties
and its trade-offs. Related documents:
* Protocol specification: [TBGDH-PROTOCOL.md](TBGDH-PROTOCOL.md).
* Per-material lifecycle and storage: [KEY-LIFECYCLE.md](KEY-LIFECYCLE.md).
* Client delivery and shared browsers:
  [CLIENT-DELIVERY-AND-SHARED-BROWSERS.md](CLIENT-DELIVERY-AND-SHARED-BROWSERS.md).

Contents
1. [Scope and threat model](#1-scope-and-threat-model)
2. [Primitives](#2-primitives)
3. [Identity and pre-keys](#3-identity-and-pre-keys)
4. [Conversations: one protocol for direct and group](#4-conversations-one-protocol-for-direct-and-group)
5. [The server's cryptographic role](#5-the-servers-cryptographic-role)
6. [Efficiency](#6-efficiency)
7. [Trade-off summary](#7-trade-off-summary)
8. [Residual risks and next steps](#8-residual-risks-and-next-steps)

---

## 1. Scope and threat model

**Protected:**
* message content;
* path and epoch secrets;
* authenticity of pre-keys, commits and messages (Ed25519);
* the creator-only membership rule (enforced by every client);
* the cached seed at rest (wrapped).

**Not protected:**
* metadata: who talks to whom, when, sizes, membership, creators, group names,
  epochs/committers, presence.

| Party | Trusted for |
|---|---|
| Server | authentication; honest first delivery of public keys (TOFU); ordering; delivering honest JavaScript |
| Creator | deciding membership (not message secrecy) |
| Members | not uploading malformed commits (DoS) |
| Browser profile | holds wrapped seeds and, while logged in, the tab unlock key |

A malicious server can MITM at first contact, serve modified JS, or guess passphrases
offline.

## 2. Primitives

X25519, Ed25519 (`@noble/curves`); PBKDF2-HMAC-SHA512 100k; HKDF-SHA256 with labelled
info `"E2E-v2|<label>|<ctx>"`; SHA-256 (`@noble/hashes`); ChaCha20-Poly1305 with random
96-bit nonces (`@noble/ciphers`). No home-grown primitives.

## 3. Identity and pre-keys

```
passphrase + salt ──PBKDF2──▶ seed ──HKDF──▶ IdentityDH (X25519, published)
                                     ├─────▶ IdentitySig (Ed25519, published)
                                     └─────▶ PreKeyRoot ──HKDF──▶ SPK(id), OTPK(id) (published, signed)
```

### 3.1 Passphrase-derived identity

* The server holds a verifier (salt and public keys). All security reduces to
  passphrase entropy.
* In exchange, everything is recoverable on any device from the passphrase.

### 3.2 Local caching

The seed is cached only in wrapped form:
* under a key derived from the **login password**, for logins on the same browser;
* under a random **per-tab** key kept in `sessionStorage`, for reloads.

The passphrase is never stored. See KEY-LIFECYCLE §2 and
CLIENT-DELIVERY-AND-SHARED-BROWSERS §2.

### 3.3 Why seed-derived pre-keys do not weaken the passphrase

1. **No new verifier.** A guess must first compute the seed (the expensive PBKDF2).
   The identity public key already confirms it. Pre-keys are further PRF outputs and
   offer no faster filter.
2. **No structural relation to message keys.** Message keys derive from random path
   secrets.
3. **Unchanged compromise model.** Seed compromise already yields everything.

What deterministic OTPKs give up is forward secrecy for the encapsulation to a pre-key
leaf, consistent with the rest of the scheme. Each pre-key leaf is replaced on the
member's first commit.

### 3.4 Signatures

The following are signed and strictly verified by clients:
* SPKs and OTPKs: `"PreKey-v2|type|id|" ‖ pub`;
* commits: `"GroupCommit|" ‖ body`;
* messages.

## 4. Conversations: one protocol for direct and group

All conversations use TBGDH v2. This replaces the former static-DH direct scheme.

**Why:**
* Direct chats can be **promoted** (creator adds a third member) and groups
  **demoted** (creator removes down to two).
* With two schemes, each transition would require a cryptographic migration:
  * a new key;
  * a history boundary;
  * after demotion, pair-specific direct seeds per membership era.
* With one protocol, promotion and demotion are ordinary `add`/`remove` commits.

**Consequences for 2-member conversations:**

| Property | Old direct scheme | Now |
|---|---|---|
| Creation while peer offline | ✔ (static DH) | ✔ (peer's claimed pre-key) |
| Depends on a server nonce | yes | no (removed) |
| Deniability | ✔ | ✘ (messages signed) |
| Post-compromise security | ✘ | ✔ after an `update` |
| Promotion / demotion | impossible | commits |
| Recoverable from passphrase | ✔ | ✔ (commit log + `selfEncap`) |

**Membership authority.**
* Only the creator (`tree.owner`, bound into the tree hash) may add or remove.
* Clients reject violating commits even if the server accepted them.

**History policy.**
* Adds to a group share history via the epoch chain.
* A promotion does not: newcomers never receive the prior 1:1 content.

| Property | Status |
|---|---|
| Confidentiality vs. server | ✔ |
| Eviction of removed members | ✔ |
| Creator cryptographic privilege | none (authority only) |
| Sender authentication | ✔ |
| Commit integrity | ✔ |
| Forward secrecy | ✘ by design |

## 5. The server's cryptographic role

* Public key directory (TOFU).
* One-time pre-key distribution: each OTPK is handed out once.
* Ordering: message `seq` and epoch CAS.
* Verifies commit signatures with stored public keys and enforces the creator rule
  before mirroring membership.
* Delivers the JavaScript.

It never holds, derives or transforms a secret.

## 6. Efficiency

| Operation | Cost |
|---|---|
| Registration | 1 PBKDF2 (identity) + 1 PBKDF2 (password wrap) |
| Login on a known browser | 1 PBKDF2 (password unwrap) |
| Reload | none (tab unlock) |
| Commit build | ≤ 4 levels; ≤ n−1 encapsulations |
| Commit apply | 1 decapsulation + ≤ 4 HKDF/X25519 + hash |
| Conversation load | replay of all commits |
| Message | 1 HKDF + 1 AEAD + 1 Ed25519 |
| Batch history | worker (main-thread fallback) |

## 7. Trade-off summary

| Decision | Gains | Costs |
|---|---|---|
| Everything from the passphrase | any device; full recovery | no FS; offline guessing |
| Wrapped seed cache (password + tab) | no prompts on a known browser; nothing plaintext at rest | login password becomes a local guessing target on shared profiles |
| One protocol for all conversations | promotion/demotion are commits; DMs gain PCS and eviction | DMs lose deniability; DMs need pre-keys |
| Creator-only membership | familiar product semantics; no hostile removals | single point of authority; no transfer; creator cannot leave |
| History boundary on promotion | 1:1 content stays private | newcomers still see that earlier messages exist (metadata) |
| Epoch chain, immutable messages | O(1) per change | members read all group history (policy) |
| Signed commits + CAS | verifiable membership | member DoS possible |

## 8. Residual risks and next steps

1. Stronger passphrase KDF and a strength meter.
2. Key fingerprints / safety numbers (TOFU).
3. Server-side structural validation of encapsulation coverage (limits member DoS).
4. Ownership transfer and "leave conversation".
5. Local cache of conversation state for O(new commits) loads.
6. WebAuthn PRF for the seed cache (CLIENT-DELIVERY-AND-SHARED-BROWSERS §2.6).