# ADR-011: OPAQUE Password Authentication

## Status

Accepted. Amended by [ADR-017](./017-opaque-setup-rotation.md), which builds the key rotation this decision left for later. Amended before 1.0.0: OPAQUE is the only password protocol. The first version of this decision kept classic password sign-in beside OPAQUE under `AUTH_PASSWORD_PROTOCOL` (`classic`, `opaque`, `both`) with a move from one to the other; the owner chose OPAQUE only, with no compatibility until after 1.0.0, so that setting, the move, and classic sign-in are removed (see the decision "OPAQUE Only" below).

## Context

Classic password sign-in sent the password to the server, which checked it against an Argon2id hash (ADR-002). The server, and anything that could read its memory, logs, or TLS termination, saw every password in the clear at every sign-in, registration, and change. A breach of the hash table still allows offline guessing, and nothing stops guesses from being prepared before the breach.

OPAQUE (RFC 9807, an asymmetric password-authenticated key exchange) removes both problems: the client proves the password through an oblivious PRF and a key exchange, the server stores a record that it cannot open, and an attacker who steals the records can start guessing only after the theft, one account at a time. Issue #12 asks for it, and issue #13 (the cryptography baseline) asks that a later hybrid post-quantum aPAKE can take its place.

The forces:

- **Browsers need a client.** The npm package `@serenity-kit/opaque` (1.x, WebAssembly built from opaque-ke 4) is the maintained JavaScript client. A server suite that matches its defaults lets browsers use it unchanged.
- **The server has to keep state between two round trips** of a sign-in, without trusting the client to bring it back.
- **Each sign-in start is a testable guess.** The client can check a password guess offline against the server's first answer, before it sends anything back. Brute-force protection (ADR-002) cannot wait for the second round trip.
- **Unknown usernames must look like real ones**, or the first answer reveals which accounts exist.
- **One password protocol is simpler and safer than two.** Two protocols side by side double the code that handles passwords, and a fallback to the classic one gives back what OPAQUE takes away. Before 1.0.0 the library promises no compatibility, so applications can switch their clients at once.
- **Two-factor authentication (ADR-008) and the method isolation of ADR-003 stay as they are**: OPAQUE is a way to prove a password, not a new sign-in method.
- **The core stays free of crypto crates** (ADR-001), and the facade's default features stay free of HTTP crates.

## Decision

- **OPAQUE-3DH as RFC 9807 specifies it, on opaque-ke 4.** opaque-ke 4.0.1 is the current stable release and implements the final RFC. A new adapter crate, `rsauth-opaque`, implements the core's `OpaqueServer` port and holds a Rust client of the same suite; the core never depends on opaque-ke, and `make boundaries` keeps it out. The facade exposes the crate as the `opaque` feature, on by default, since password sign-in (the default method) needs it.
- **One cipher suite, named in every record.** ristretto255 for the OPRF and the key exchange, 3DH with SHA-512, and Argon2id key stretching on the client with `t = 3`, `m = 64 MiB`, `p = 4`, and a zero salt (the second recommended option of RFC 9106). The default identifiers (the two public keys), no context, and base64url without padding on the wire. These are the defaults of `@serenity-kit/opaque`, and a test opens a record the npm package made. The reasons: ristretto255 is a prime-order group without cofactor pitfalls and is RFC 9807's first configuration, SHA-512 matches its output size, and RFC 9807's own Argon2id parameters (`m = 2 GiB`) crash browser tabs, while 64 MiB runs in every browser and on phones. Each record stores the suite's name (`opaque-v1`) and the server's public key.
- **Protocol versioning.** A record of a suite the server does not run is treated as missing (the fake record answers), so a later suite, such as a hybrid post-quantum aPAKE for issue #13, can run beside this one under a new name, and accounts can move one at a time.
- **OPAQUE Only.** Password sign-in is OPAQUE: there is no classic sign-in, registration, change, or administrator-set password, no `PasswordHasher` port, and no `auth.password_credentials` table. While `password` is off in `AUTH_METHODS`, the OPAQUE service, ports, and routes do not exist, and a test seals the ports.
- **`AUTH_OPAQUE_SETUP` holds the server setup**, required while password sign-in is on (without it the server does not start): the OPRF seed (64 bytes), the server's private key (32 bytes), and a public key for fake records (32 bytes, opaque-ke's `dummy_pk`), 128 bytes in base64url, after the suite's name and a colon (`opaque-v1:...`). The server refuses a value that names no suite, and at startup one of another suite than it runs ([ADR-018](./018-crypto-baseline.md)), so a later suite gets setups of its own. `rsauth::opaque::generate_setup()` (or the example `opaque-setup`) makes one; a setup from `@serenity-kit/opaque`'s `createSetup` needs the `opaque-v1:` prefix in front. Every record depends on it, so it is a long-lived secret like a signing key.
- **Server state lives in storage, used once.** A start stores the server's state under the SHA-256 hash of a random 256-bit token that only the client receives, with its purpose (sign-in, registration, change, enrollment), the username or account, the IP slot its start reserved, and a 60-second expiry. The finish takes (deletes) it in one statement. The 3DH transcript binds the finish to the client that started it: only the holder of the client's ephemeral key can produce a valid finalization. The purge (`AuthService::purge`) deletes expired states and expired enrollments.
- **Failures count at the start.** A sign-in start reserves a failure for the account (or the unknown username) and the client IP under the shared `LoginGuard`, before it answers; a finish that proves the password gives both back, and the IP slot it gives back is exactly the one its start reserved (the IP key and window stored with the state), so a proof never frees a newer window's slot. A change start reserves a failure the same way, and only after it has checked that the caller has an OPAQUE record to change (otherwise it fails with `VALIDATION_ERROR` on `current` and counts nothing). A start whose reservation fills the window locks the account at once, and only its own correct finish lifts that lock. Abandoned starts therefore lock like wrong passwords.
- **Unknown usernames get a fake record.** opaque-ke answers a missing record with one built from the current setup's fake public key, a masking key drawn at random on every call, and an OPRF key derived from the seed, a fixed prefix, and the canonical username. Only the OPRF key is stable across starts, as for a real record; the masked part of every answer, real or fake, differs on each call anyway (its nonce is random). The answer has the same size and cost, and no password opens it. Accounts without an OPAQUE record (invited accounts that have not enrolled, accounts without a password, or a record of another suite or of a setup the server no longer has) get the same answer.
- **A fresh random credential identifier per record.** The server's OPRF key for an account derives from a random identifier stored with its record, never from the username. The registration start therefore cannot serve as an OPRF oracle for an existing account's key, and nothing can be precomputed for a record before it exists.
- **The same outcome as every sign-in.** A proven password yields a `SignIn`: a session with method `password`, or, while `AUTH_MFA` is on, the second step for accounts that need one. Disabled accounts fail only after the password is proven. With two-factor authentication on, the finish checks that the record it proved is still the account's record (same credential identifier) before it opens the second step, so a password changed or reset between the start and the finish yields `INVALID_CREDENTIALS`, not a challenge.
- **Flows.** Registration (setup token for the first administrator, open registration afterwards). A password change in two round trips that proves the current password and registers the new one at once, then revokes the caller's other sessions and challenges.
- **One credential per account, under a row lock.** Every credential write (the OPAQUE `save`, an enrollment, an administrator's reset) locks the `auth.users` row (`FOR UPDATE`) and runs in one transaction, so a reset cannot interleave with a racing registration.
- **Administrators enroll instead of choosing a password.** The server must not see a password under OPAQUE, so `AdminService::invite` creates an account without a credential, and `AdminService::enroll` (an administrator's password reset) deletes the account's record and earlier enrollment in one transaction, unlocks the account, and revokes its sessions and open challenges. Both return an enrollment token: 256 random bits, stored as its SHA-256 hash in `auth.opaque_enrollments` (one per account, so a new token replaces the old one), valid for `AUTH_OPAQUE_ENROLL_HOURS` (default 72, from 1 to 720), and never logged. The application hands it to the person (a link with the token in its fragment). The person registers a password with it through `POST /auth/opaque/enroll/start` and `/finish`; the start checks the token without spending it, and the finish spends it and stores the record in one statement under the row lock, so a token works once. Both administrator operations need the administrator role and, while two-factor authentication is on, a recent step-up. There is no other way for an administrator to set a password. Unlock clears a lockout.
- **No core rate limit on registration starts.** `register_start` and `enroll_start` count no failures (they prove nothing). The axum routes run the shared `RateLimiter` in front of them, as in front of every public route; applications that call the service without axum must run `auth.limiter().check` (or their own limit) first.
- **Functions first.** `OpaqueService` holds every operation on plain bytes; the contracts decode the base64url messages and build the answers; the axum routes `/auth/opaque/{login,register,password,enroll}/{start,finish}`, `POST /admin/users/invite`, and `POST /admin/users/{id}/enroll` only translate.
- **Key rotation** ([ADR-017](./017-opaque-setup-rotation.md)). Replacing `AUTH_OPAQUE_SETUP` alone invalidates every record (they then get the fake answer, logged as `rsauth.opaque.setup-changed`). A rotation moves the old value to `AUTH_OPAQUE_SETUP_PREVIOUS`, which answers the records whose server key is its own; a sign-in that proves such a record hands the client a rekey token, with which it registers the same password under the current setup.
- **The export key stays on the client.** The Rust client returns it from the registration finish and the login finish in a buffer wiped on drop, and wipes opaque-ke's own copy. [ADR-016](./016-vault-password-slots.md) makes it a vault slot (`password`): after a password change the client rewraps that slot with the new export key in a vault `PATCH`, and after an enrollment the slot is stale. The vault binds the slot to the record's credential identifier (`OpaqueRepository::identifier`), read only while both password sign-in and the vault are on.
- **Out of scope here:** OPAQUE-backed encryption passphrases, mobile clients, and the hybrid post-quantum aPAKE.

## Consequences

### Positive

- The server never sees a password; logs, memory dumps, and TLS termination cannot leak one, and the server stores no password hash.
- A stolen record table allows no precomputation, and offline guessing costs an Argon2id evaluation per guess per account.
- Browsers use `@serenity-kit/opaque` with its defaults; native Rust clients use `rsauth::opaque`.
- Lockouts, rate limits, two-factor authentication, sessions, and step-up work as for every sign-in method.
- One password protocol: no fallback, no move between protocols, and no code path that sees a password on the server.

### Negative

- Two round trips per sign-in, and the key stretching runs on the client (about half a second and 64 MiB on a laptop; slower on old phones).
- The server can no longer enforce the password policy: clients must check length (12 to 256 bytes) themselves, and the server cannot reject breached passwords.
- A forgotten OPAQUE password needs an enrollment: an administrator's (`AdminService::enroll`), or the self-service recovery by email of [ADR-013](./013-smtp-mailer.md), which offers one after a mailed code or link and keeps the old password until it is used. The enrollment token is a bearer secret until it is used or expires, so it must reach the person over a channel the application trusts.
- Losing `AUTH_OPAQUE_SETUP` loses every OPAQUE password.
- Applications must switch their clients to OPAQUE at once; accounts that held only a classic password lost it with the dropped table and need an administrator's enrollment.
- opaque-ke 4 depends on the RustCrypto 0.10 generation (sha2 0.10, digest 0.10, hkdf 0.12, rand_core 0.6) and on `elliptic-curve` 0.13 even when only ristretto255 is used, so these compile beside the workspace's newer versions, and `crypto-bigint` 0.5 comes in through `elliptic-curve` (with a timing advisory, RUSTSEC-2026-0387). The advisory is accepted: `crypto-bigint` arrives only through `elliptic-curve` 0.13 (its `arithmetic` and `hash2curve` features), which only opaque-ke and voprf enable, and with ristretto255 as the only group no Weierstrass curve arithmetic is instantiated, so the affected code never runs. The repository has no `cargo audit` or `cargo deny` configuration to record an ignore in; a later audit configuration should ignore this advisory with that reason until opaque-ke 5 removes the dependency. The move to opaque-ke 5 (on the newer generation, with ML-KEM support) follows its stable release. opaque-ke 4 also pins `generic-array` 0.14.7, which the lock file now uses.

### Neutral

- The facade's default features are `postgres` and `opaque`; a crate that only migrates (`migrate`) builds no OPAQUE code.
- Sessions from OPAQUE carry the method `password`; logs mark the protocol (`protocol = "opaque"`).

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| Keep the classic protocol only | The server sees every password; issue #12 asks for an aPAKE |
| Keep classic beside OPAQUE (`AUTH_PASSWORD_PROTOCOL`, with a move at the next sign-in) | Two password code paths, and a fallback that lets the server see passwords again; before 1.0.0 no compatibility is promised, so the owner removed it |
| SRP-6a | Not an aPAKE in the modern sense (no precomputation resistance), older groups, no RFC-track successor; OPAQUE is the IETF's choice |
| P-256 with SHA-256 | Works with `@serenity-kit/opaque`'s `p256` build only, which browsers do not get by default; no gain over ristretto255 |
| RFC 9807's recommended Argon2id parameters (`m = 2 GiB`) | Crash browser tabs and run out of memory on phones |
| Credential identifier = username | The registration start then evaluates the OPRF with an existing account's key: an oracle for that key |
| Counting failures at the finish | A client can test guesses offline against each start's answer and never finish |
| Client-side state only (no server state) | The server state must stay with the server; a signed or encrypted blob would need its own key and replay protection |
| opaque-ke 5.0 pre-release | Not stable yet; a security protocol should not ship on a pre-release |
| A new sign-in method `opaque` in `AUTH_METHODS` | It is a way to prove a password, not a method: sessions, isolation, and policies would split for no reason |

## References

- [RFC 9807: The OPAQUE Augmented PAKE Protocol](https://www.rfc-editor.org/rfc/rfc9807)
- [RFC 9106: Argon2](https://www.rfc-editor.org/rfc/rfc9106) (section 4)
- [opaque-ke](https://github.com/facebook/opaque-ke) and [`@serenity-kit/opaque`](https://github.com/serenity-kit/opaque)
- Issue #12 (OPAQUE), issue #13 (cryptography baseline and post-quantum readiness)
