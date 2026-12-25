# Client Delivery and Shared Browsers

This document answers two questions about the deployed system:

1. What are the vulnerabilities and trade-offs of serving the app as a single-page
   application, compared to other ways of delivering the client?
2. Can we guarantee that two users sharing one browser do not leak cryptographic
   material to each other?

Each statement refers to what the code does today.

Contents
1. [Serving the client as an SPA](#1-serving-the-client-as-an-spa)
2. [Two users, one browser](#2-two-users-one-browser)

---

## 1. Serving the client as an SPA

### 1.1 What is actually deployed

* Flask serves one data-free HTML shell (`templates/index.html`) and a Vite bundle
  from `/static/dist/`.
* Routing happens client-side (`App.jsx`). Data flows only through JSON endpoints and
  Socket.IO.
* All keys live in one long-lived JavaScript realm per tab, owned by `CryptoManager`.
* The server enforces authentication and membership on every API call. Client-side
  route guards are cosmetic.

### 1.2 Alternatives compared

| Aspect | **SPA (current)** | Server-rendered multi-page app | SSR + hydration | Signed native / desktop app | Browser extension |
|---|---|---|---|---|---|
| Who supplies the code that holds keys | The server, on every load | The server, on *every navigation* (more chances to inject) | The server, plus a server render path | Signed build; updates auditable | Store-signed package; pinned until update |
| Can the server render plaintext? | No (data-free shell) | No, if done correctly: it cannot decrypt | Dangerous: a render path exists where plaintext must never appear | N/A | N/A |
| Key lifetime in memory | Whole tab session | One page; keys must be re-loaded per navigation | Same as SPA after hydration | Process lifetime, OS protections available | Background page lifetime |
| Local persistence needed | Wrapped seed + per-tab unlock | More: every page needs the keys again → either re-prompt per page or persist more | Same as SPA | OS keystore / secure enclave | `chrome.storage`, isolated from web origins |
| XSS blast radius | Total within the origin | Total within the origin | Total; plus server template injection risks | Renderer XSS can escalate to native code (Electron) unless sandboxed | Much smaller: web pages cannot script the extension origin |
| Isolation between local users | Only the browser profile | Same | Same | OS user accounts, keychain ACLs | Browser profile |
| UX / cost | One PBKDF2 per login, instant navigation | PBKDF2 or unlock per page | Complex build, two render paths | Distribution, signing, update infrastructure | Store review, per-browser builds |

**Conclusion.** Among *web-delivered* options, the SPA is the best fit for this scheme:
* It minimises how often the server delivers key-handling code.
* It keeps keys in memory instead of re-persisting them on each navigation.
* It has no server render path that could ever touch plaintext.

Stronger guarantees, specifically code that a compromised server cannot swap, require
leaving the web delivery model (extension or signed native app).

### 1.3 Vulnerabilities of the current SPA and their status

| # | Vulnerability | Applies to | Status in this codebase |
|---|---|---|---|
| V1 | **Malicious code delivery.** The server (or anyone controlling it) can serve JS that exfiltrates keys. | All web delivery | Not mitigable by the app. Mitigations are reproducible builds with published bundle hashes, or an extension/native client. |
| V2 | **XSS = full compromise.** Any script running in the origin can read IndexedDB and `sessionStorage` and therefore the session-unlockable seed. | All web delivery | React escapes all text (no `dangerouslySetInnerHTML`). A strict **CSP** is now sent by `app.py` (`script-src 'self'`, no inline scripts, `frame-ancestors 'none'`, `connect-src` limited to this host). The inline `onerror` in `index.html` was removed to comply. |
| V3 | **Long-lived secrets in memory.** Identity and epoch secrets stay in the JS heap for the tab's life. JS cannot reliably zeroise memory (GC copies, strings). | SPA | Accepted. Logout drops all references (`signOut`). The tab process memory is still exposed to OS-level attackers. |
| V4 | **Cosmetic route guards.** | SPA | Not a vulnerability: every API route is checked server-side (`login_required`, `require_participant`). The shell contains no data. |
| V5 | **Supply chain.** The entire dependency tree runs with key access in one bundle. | All JS delivery | Dependencies are few (React, socket.io-client, audited `@noble/*`). **Recommendation:** commit `package-lock.json` (currently git-ignored) and audit updates. |
| V6 | **Version skew.** A long-lived tab may run an old bundle against a newer server. | SPA | Envelopes and commits carry a protocol version (`v: 2`) and are rejected if unknown. Old tabs fail closed. |
| V7 | **Global debugging hooks.** | SPA | `window.cryptoManager` (which exposed `seal`/`open`) was **removed**. Only `window.cryptoStatus` remains: read-only status with no secrets. |
| V8 | **CSRF against cookie-authenticated JSON.** | All cookie sessions | The session cookie is `HttpOnly` and `SameSite=Lax`. JSON bodies are parsed only with a JSON content type. Socket.IO is same-origin. |
| V9 | **Source maps in production** (`vite.config.js: sourcemap: true`). | Bundled apps | No secret exposure. This eases reverse engineering, which is irrelevant for open code. Disable if that matters. |
| V10 | **Browser extensions** with host permissions can read the DOM and inject into the origin. | All web delivery | Not mitigable by the app. Users on untrusted profiles should not use it. |
| V11 | **Clickjacking / framing.** | All web delivery | `frame-ancestors 'none'` and `X-Frame-Options: DENY`. |

### 1.4 What the SPA model buys the crypto design

* A single decrypted identity per tab, derived once per login. Navigation never
  re-derives keys or writes them to storage.
* The server never needs, and never gets, a code path that touches plaintext
  (ARCHITECTURE §4).
* Lazy per-conversation sessions and worker decryption keep the UI responsive
  without persisting state.

---

## 2. Two users, one browser

### 2.1 Short answer

**No. No web application can guarantee that, and this one does not.**
All users of a browser profile share the same origin storage: IndexedDB, the
cookie jar, saved passwords and installed extensions. Anyone with that profile
can open developer tools. Namespacing records by username
(`alice:…`, `bob:…`) is organisation, not access control.

What *can* be stated precisely is below:
* what material exists on the device at each moment;
* what a second user can obtain in each situation;
* which of those situations the app protects against and to what strength.

### 2.2 What is stored, and when

| Moment | IndexedDB (`e2e-keystore/records`) | `sessionStorage` (this tab only) | JS memory (this tab) |
|---|---|---|---|
| After registration / login | `<u>:seed-password` (seed wrapped under HKDF(PBKDF2-100k(login password, salt))), `<u>:seed-session:<tab>` (seed wrapped under a random tab key) | `e2e_unlock:<u>` = the tab key | identity, conversation secrets |
| After reload of the same tab | unchanged | unchanged | re-unlocked from the session copy |
| After **Logout** | `<u>:seed-password` only | cleared | cleared |
| After **Logout & forget this device** | nothing of `<u>` | cleared | cleared |
| Never | the passphrase, the login password, or any unwrapped seed | — | — |

Legacy plaintext from earlier versions is deleted on first initialisation
(`purgeLegacyStorage`):
* the old `e2e-crypto-store` database held plaintext passphrases;
* records named `<u>:identity-seed` held plaintext seeds.

### 2.3 What user B can obtain from user A, by scenario

| Scenario | B obtains | Why / protection |
|---|---|---|
| A logged out normally; B uses the profile afterwards | A's password-wrapped seed only | B must guess **A's login password** offline (PBKDF2-100k per guess). Strength equals the password's; a weak password falls quickly. |
| A used **Logout & forget this device** | Nothing from this app | `clearUserData` removed every record of A. |
| A closed the tab without logging out | A's server session (cookie) **and** a session-wrapped seed whose key died with the tab | B can act as A towards the server: see metadata, rename groups. B cannot decrypt or sign: commits and messages need the seed, and the app will prompt for the passphrase. **Exception:** browser "restore tabs" also restores `sessionStorage`, which would restore the unlock key. |
| A left the tab open | Everything | B *is* A in that tab. |
| A let the browser **save the login password** | Everything | B autofills A's password, logs in as A, and the app unwraps A's seed. Never save the password on a shared profile. |
| A and B logged in concurrently in different tabs | B's login replaces A's session cookie (one cookie jar per profile). A's keys stay in A's tab memory and are never used for B. | Requests from A's tab are then authenticated as B. The server rejects A's sends (envelope sender ≠ session user), so nothing is mis-attributed. B can still inspect A's open tab with devtools. |
| B is malicious *before* A uses the browser (extension, devtools snippet, keylogger) | Everything A types, including the passphrase and password | No web app can defend against a compromised client environment. |
| B has OS-level access (same OS account, forensics) | Possibly everything | JS memory, swap and browser files are readable. This is outside the browser's threat model. |

### 2.4 What *is* guaranteed

1. **No accidental cross-use.**
   * Every keystore record, unlock key and in-memory session is bound to one username.
   * Switching users in a tab calls `cleanup()` before a new identity is derived.
   * Sessions are built per conversation for the current username only.
   * A's keys are never used to decrypt or sign on behalf of B.
2. **No plaintext secrets at rest.** The passphrase and login password are never
   written. Seeds are stored only AEAD-wrapped.
3. **After A logs out, recovering A's keys requires A's login password.** After
   "forget this device", nothing of A remains.

### 2.5 Recommendations for users

* Use **separate OS accounts or browser profiles**. This is the only real isolation
  boundary a browser offers.
* On shared computers use **Logout & forget this device**, and never let the browser
  save the login password or the passphrase. Passphrase fields request
  `autocomplete="off"` / `new-password`, but browsers may ignore that.
* Close tabs after logging out, and disable "continue where you left off"
  session restore.
* Choose a strong login password: on a shared profile it protects the cached seed.

### 2.6 Possible future hardening

* **WebAuthn PRF**: wrap the cached seed with a secret from a platform authenticator
  (biometric/PIN). A second user of the profile could then not unwrap it even with
  the password.
* An opt-out of seed caching ("never remember on this device"), which would mean a
  passphrase prompt per login.