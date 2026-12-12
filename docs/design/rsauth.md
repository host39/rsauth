# RSAuth Design

Status: draft v2 (2026-11-30). Working spec for `0.1.0` plus the unreleased sign-in methods (see [Sign-In Methods](#sign-in-methods) and [ADR-003](../adr/003-sign-in-methods.md)), the rename, functions first ([ADR-004](../adr/004-functions-first.md)), OpenID Connect sign-in ([ADR-005](../adr/005-openid-connect.md)), and two-factor authentication ([ADR-008](../adr/008-two-factor-authentication.md)).

## Goal

A reusable authentication and authorization library for the owner's Rust applications on sqlx and Postgres. An application adds the library, runs its migrations, and calls its services from whatever serves its requests: any HTTP framework, or none. Axum applications can instead turn on the axum adapter, mount its router, and put its guard in front of protected routes. Every application becomes a client of this library, so security fixes and new sign-in methods land once.

The library is functions first ([ADR-004](../adr/004-functions-first.md)): the services hold every operation, the core reads and answers requests on plain strings, and the axum adapter is an opt-in feature on top.

### Generic by Design

RSAuth knows nothing about the applications that use it. Code, docs, examples, tests, table and column names, error codes, and configuration must not mention any particular application or its features. Anything application-specific (profile fields, settings, per-app permissions, product names) stays in the application, which keeps its own tables that reference `auth.users (id)`. When an application needs something new from the library, it is added here only as a general capability that any application could use. Examples use neutral names (`example`, `my-app`, `widgets`).

The design follows the same clean/DDD layering as the RustInit template (`host39/template-rust-init`): domain logic in a pure core crate, adapters in their own crates, and dependency rules checked by a script.

### Scope

- Sign-in methods chosen at startup (`AUTH_METHODS`): any of `password`, `microsoft`, `oidc`, and `email`. A method that is off has no service, no routes, and no token checks. See [Sign-In Methods](#sign-in-methods).
- Microsoft Entra ID sign-in: access tokens checked on every request against the tenant's signing keys; accounts linked by tenant and object id; the first sign-in creates a pending account that the application or an administrator approves.
- OpenID Connect sign-in with any standards-compliant provider (Authelia and others), configured by issuer URL: the client runs the code flow with PKCE and exchanges the ID token once for an RSAuth session; accounts linked by issuer and subject, with the same pending accounts.
- Passwordless email sign-in ([ADR-006](../adr/006-email-sign-in.md)): one mailed challenge redeemed by an 8-character code or a link, through a `Mailer` port that the application implements or the opt-in `smtp` feature fills ([ADR-013](../adr/013-smtp-mailer.md)); accounts selected only by a verified address.
- Built-in SMTP mailer ([ADR-013](../adr/013-smtp-mailer.md)): the opt-in facade feature `smtp` (crate `rsauth-smtp`, `rsauth::smtp`) implements `Mailer` over SMTP with lettre, configured by the `AUTH_SMTP_*` variables.
- Password recovery by email ([ADR-013](../adr/013-smtp-mailer.md)): while `password` and `email` are enabled and `AUTH_PASSWORD_RECOVERY_URL` is set, `RecoveryService` mails a code and a link to the verified address and resets the account to an OPAQUE enrollment; the server never sees the new password.
- An optional end-to-end encryption key vault ([ADR-007](../adr/007-e2ee-vault.md)), chosen at startup with `AUTH_VAULT` (off by default): clients wrap a data key they made into slots (passphrase, recovery key, security key) and the server stores only opaque wraps; applications encrypt their own records with the data key. See [Key Vault](#key-vault).
- Optional two-factor authentication ([ADR-008](../adr/008-two-factor-authentication.md)), chosen at startup with `AUTH_MFA` (off by default): authenticator app codes (TOTP) and single-use recovery codes as the second step of password and email sign-in, per-role enforcement, step-up for sensitive changes, and a lockout of its own; security keys and passkeys (WebAuthn) as a further second factor with `AUTH_MFA_WEBAUTHN` ([ADR-009](../adr/009-security-keys.md)). See [Two-Factor Authentication](#two-factor-authentication).
- Username and password sign-in over OPAQUE (RFC 9807, [ADR-011](../adr/011-opaque-password-authentication.md)), the only password protocol: the server never sees the password and stores no password hash. See [OPAQUE Password Authentication](#opaque-password-authentication).
- Opaque bearer session tokens stored as SHA-256 hashes (immediately revocable, no signing keys to manage).
- First-run setup: the first account becomes an administrator and needs a setup token.
- Roles for authorization: `administrator`, `manager`, `user`.
- Account administration: invite (the person sets a password with a single-use enrollment token), disable, reset password (a fresh enrollment), change role, delete, with a last-administrator guard.
- Session management: list own sessions (devices), revoke one, revoke all others.
- Brute-force protection: temporary account lockout after repeated wrong passwords (even the correct password is refused until the lock ends), per-IP failure limits, and request rate limits on the public auth routes, with trusted-proxy handling.
- Upgrades: the library is maintained and released separately from the apps that use it; until after 1.0.0 it keeps no backward compatibility, and each release says what to change ([Upgrades and Compatibility](#upgrades-and-compatibility)).
- Postgres storage in its own schema, `auth`, with its own migrations.

### Later (Designed For, Not Built)

| Feature | Extension point |
| --- | --- |
| Passkey sign-in | A `passkey` method in `AUTH_METHODS` over the same `auth.passkeys` and verifier: discoverable credentials found by the user handle (the account id), user verification required, `aal2` sessions ([ADR-009](../adr/009-security-keys.md)) |
| Second factor for provider sign-in | RSAuth's factor on top of Microsoft or OpenID Connect sign-in, or the provider's `amr` / `acr` claims read as `aal2` ([ADR-008](../adr/008-two-factor-authentication.md)) |
| Administrator reset of factors | Opt-in `AUTH_MFA_ADMIN_RESET`: clears another account's factors, revokes its sessions, logged as `rsauth.mfa.admin-reset` |
| Several OpenID Connect providers at once | A list of `OidcConfig`s keyed by issuer; `auth.identities` already keys by (provider, issuer, subject) |
| Forward-auth headers from a trusted proxy | A method that reads `Remote-User` only from `AUTH_TRUSTED_PROXIES`; needs its own threat model ([ADR-005](../adr/005-openid-connect.md)) |
| Microsoft sign-in with RSAuth sessions | A route that exchanges a verified Microsoft token for a session (`methods` `{microsoft}`) through `SessionService`, as OpenID Connect does |
| Vault slot from OPAQUE's export key | A `password` slot kind whose wrap key derives from the export key, so the sign-in password also unlocks the vault ([ADR-011](../adr/011-opaque-password-authentication.md)) |
| Hybrid post-quantum aPAKE | A second suite beside `opaque-v1` (records carry their suite), accounts moving one at a time at their next sign-in (issue #13) |
| Approve another device from a link | A challenge state that a waiting device polls |
| Fine-grained permissions | `Permission` values checked through `Policy`; roles map to permission sets |
| JWT access tokens for other services | A token issuer port beside opaque sessions (the owner's GoAuth uses Ed25519 JWTs + JWKS) |

Each later feature adds tables and services; none changes the existing tables except by adding columns.

## Repository Layout

```text
rsauth/
  Cargo.toml                  workspace (resolver 3, edition 2024)
  crates/
    rsauth-core/              domain: entities, value objects, ports, services, AuthError, request helpers
    rsauth-crypto/            token issuer, HMAC keyed hasher, digest, MFA cipher (implements core ports)
    rsauth-https/             internal: the HTTPS fetch of the two provider adapters (hyper, rustls on aws-lc-rs, hybrid post-quantum key exchange, proxy support)
    rsauth-microsoft/         opt-in: Microsoft access token verifier + its key source on `rsauth-https`
    rsauth-oidc/              opt-in: OpenID Connect ID token verifier + its document source on `rsauth-https`
    rsauth-smtp/              opt-in: SMTP `Mailer` on lettre (rustls on aws-lc-rs, `AUTH_SMTP_*` settings, development log mode)
    rsauth-opaque/            opt-in: OPAQUE server on opaque-ke (ristretto255, 3DH, SHA-512) + a Rust client of the same suite (pure, no IO)
    rsauth-webauthn/          opt-in: WebAuthn verifier of security keys and passkeys on ring (CBOR, COSE, attestation `none` and `packed`; pure, no IO)
    rsauth-vault/             opt-in client crate of the key vault: data key, slots, seal, proof, recovery keys, record encryption (pure, no IO, builds for wasm32)
    rsauth-postgres/          sqlx repositories + migrations in schema `auth`
    rsauth-contracts/         DTOs (serde + utoipa; optional ts-rs under the `ts` feature) + the WebAuthn conversions to and from core types
    rsauth-axum/              opt-in: router, guard layer, extractors, HTTP error responses
    rsauth/                   facade: re-exports + `RsAuth::builder()`; features `postgres` (default), `axum`, `microsoft`, `oidc`, `opaque`, `smtp`, `webauthn`, `vault`, `migrate`, `contracts`, `crypto`, `testing`, `ts`
  packages/contracts/         npm package `@rsauth/contracts`: generated TS types + Zod schemas
  examples/server/            minimal axum app using the facade (docs and smoke tests)
  docs/                       design, ADRs, integration guide
```

Dependency rules (checked by `scripts/boundaries.mjs`, like the template):

| Crate | Must not depend on |
| --- | --- |
| `rsauth-core` | `axum`, `http`, `hyper`, `tower`, `sqlx`, `utoipa`, `ts-rs`, `argon2`, `aws-lc-rs`, `chacha20poly1305`, `hmac`, `opaque-ke`, `ring`, `rustls`, `sha1`, `sha2`, any other rsauth crate |
| `rsauth-crypto` | `axum`, `sqlx`, `rsauth-postgres`, `rsauth-axum` |
| `rsauth-microsoft` | `axum`, `sqlx`, `argon2`, `rsauth-postgres`, `rsauth-axum`, `rsauth-crypto` |
| `rsauth-oidc` | `axum`, `sqlx`, `argon2`, `rsauth-postgres`, `rsauth-axum`, `rsauth-crypto`, `rsauth-microsoft` |
| `rsauth-postgres` | `axum`, `utoipa`, `rsauth-axum`, `rsauth-crypto`, `rsauth-microsoft`, `rsauth-oidc`, `rsauth-opaque` |
| `rsauth-webauthn` | `axum`, `http`, `hyper`, `rustls`, `sqlx`, `tokio`, `utoipa`, every rsauth crate but `rsauth-core` (pure checks on bytes) |
| `rsauth-opaque` | `axum`, `http`, `hyper`, `reqwest`, `rustls`, `sqlx`, `tokio`, `utoipa`, every rsauth crate but `rsauth-core` (pure protocol on bytes) |
| `rsauth-smtp` | `axum`, `hyper`, `native-tls`, `openssl`, `sqlx`, `utoipa`, every rsauth crate but `rsauth-core` (rule `smtp-no-infrastructure`: the core `Mailer` port over SMTP, no database, HTTP, or OpenAPI) |
| `rsauth-vault` | every other rsauth crate, `aws-lc-rs`, `axum`, `http`, `hyper`, `reqwest`, `ring`, `rustls`, `sqlx`, `tokio`, `utoipa` (the pure client of the vault; it builds for `wasm32-unknown-unknown`) |
| `rsauth-contracts` | `sqlx`, `axum`, `rsauth-postgres` |
| `rsauth-axum` | `sqlx`, `rsauth-postgres`, `rsauth-microsoft`, `rsauth-oidc`, `rsauth-opaque`, `rsauth-smtp` (it talks to core services only) |
| `rsauth-https` | any other rsauth crate, `axum`, `sqlx`, `utoipa` |
| every library crate but `rsauth-https` | HTTP clients (`hyper-util`, `hyper-rustls`, `reqwest`, `rustls-native-certs`) |
| every library crate but `rsauth-microsoft`, `rsauth-oidc`, and the facade | `rsauth-https` |

Versions match the RustInit template so applications get one copy of each crate: `axum` 0.8.9, `sqlx` 0.9.1 (Postgres, rustls with ring), `utoipa` 6.0.0, `utoipa-axum` 0.3.0, `ts-rs` 12.0.1, `tokio` 1.48, `argon2` 0.6, `sha2`, `getrandom`, `chrono`, `uuid`. Keep `reqwest`-free: the only outbound HTTP calls are `rsauth-microsoft`'s fetch of the tenant's signing keys and `rsauth-oidc`'s fetch of the provider's discovery document and keys, with hyper, hyper-util, hyper-rustls, and rustls on its aws-lc-rs provider with hybrid post-quantum key exchange ([ADR-010](../adr/010-post-quantum-tls.md)). Token signatures stay on ring. The one other outbound connection is the SMTP client of `rsauth-smtp` (lettre, rustls on aws-lc-rs with the same key exchange, [ADR-013](../adr/013-smtp-mailer.md)), only under the opt-in `smtp` feature; `make boundaries` keeps lettre out of every other crate and `scripts/check-defaults.sh` out of the facade's default features.

## Domain Model (`rsauth-core`)

### Value Objects

| Type | Rules |
| --- | --- |
| `UserId` | `Uuid` (v7, generated in Rust) |
| `Username` | 3 to 32 characters: ASCII letters, digits, underscore. Unique case-insensitively; stored as typed, compared lowercased |
| `DisplayName` | 1 to 80 characters after trimming |
| `Password` | 12 to 256 bytes; never logged (`Debug` prints `***`); the policy an OPAQUE client checks, since the server never sees the password |
| `Role` | `administrator`, `manager`, `user`; ordered so `administrator > manager > user` |
| `SessionToken` | 32 random bytes, base64url without padding; shown once; `Debug` redacted |
| `TokenHash` | SHA-256 of the token string |
| `ClientInfo` | client IP (after trusted-proxy resolution) and the first 256 characters of the user agent |
| `Email` | ASCII email address, stored lowercase, at most 254 characters; `Debug` and `Display` mask it (`j***@example.com`) |
| `AuthMethod` | Sign-in methods `password`, `microsoft`, `oidc`, `email` (the enabled ones come from `AUTH_METHODS`; `passkey` later), and the second factors `totp` and `recovery_code`, which appear only in a session's `methods` after the sign-in method (`AuthMethod::is_factor`; never accepted in `AUTH_METHODS`) |
| `Provider` | Identity provider of a linked identity: `microsoft`, `oidc` |
| `IdentityKey` | (provider, tenant, subject): for Microsoft the tenant id (`tid`) and object id (`oid`); for OpenID Connect the issuer URL and `sub`; never the email |
| `Assurance` | `aal1` (one factor) or `aal2` (a second factor verified at sign-in or by step-up) |
| `FactorKind` | `totp`, `recovery_code`; `webauthn` later (`#[non_exhaustive]`) |
| Vault values (`Kid`, `SlotId`, `Label`, `Scheme`, `VaultScheme`, `Wrap`, `Seal`, `Verifier`, `Proof`, `Salt`, `PrfSalt`, `CredentialId`, `KdfParams`) | Binary values are base64url without padding and checked for size: `Kid` 16 bytes, `Verifier` and `Proof` 32, `Wrap` a 24-byte nonce then 16 to 256 bytes, `Seal` 16 to 64, salts 16 to 64, `CredentialId` 1 to 1023. `SlotId` is a lowercase hyphenated UUID chosen by the client; `Label` at most 64 characters, trimmed, no control characters (refused, never trimmed, since the seal covers it); `Scheme` 1 to 64 characters of `a-z 0-9 . _ / -`. `KdfParams`: `argon2id`, m 19456 to 131072 KiB, t 1 to 16, p 1 to 4 |

### Entities

```rust
struct User {
    id: UserId, username: Username, display_name: DisplayName, role: Role,
    disabled_at: Option<DateTime<Utc>>, created_at, updated_at,
    lockout: Lockout,
    pending_since: Option<DateTime<Utc>>,   // created by a provider sign-in, waits for approval
    email: Option<Email>, email_verified_at: Option<DateTime<Utc>>, // only a verified email selects the account
}
struct Lockout { failed_count: u32, lockouts: u32, last_failed_at: Option<DateTime<Utc>>, locked_until: Option<DateTime<Utc>> }
struct PasswordCredential { user_id: UserId, hash: String, changed_at: DateTime<Utc> }
struct Session {
    id: SessionId, user_id: UserId, token_hash: TokenHash,
    methods: Vec<AuthMethod>, assurance: Assurance,
    created_at, last_used_at, expires_at, user_agent: String, ip: Option<IpAddr>,
    stepped_up_at: Option<DateTime<Utc>>, // the last step-up to aal2 on this session
}
struct TotpFactor { user_id: UserId, secret: Vec<u8> /* sealed */, last_step: i64, created_at, confirmed_at: Option<DateTime<Utc>> }
struct MfaChallenge { token_hash: TokenHash, user_id: UserId, purpose: MfaPurpose /* verify, enroll */, method: AuthMethod, created_at, expires_at }
struct Factors { totp: bool, recovery_codes: u32 } // what an account has enrolled
struct Challenge {   // a mailed email sign-in or address confirmation
    id: ChallengeId, email: Email, purpose: Purpose /* sign_in, change */, user_id: Option<UserId>,
    code_hash: TokenHash, token_hash: TokenHash, attempts: u32,
    created_at, expires_at, consumed_at: Option<DateTime<Utc>>,
}
```

```rust
struct Vault { user_id: UserId, kid: Kid, epoch: i64, verifier: Verifier, seal: Seal, slots: Vec<KeySlot>, created_at, updated_at } // one per account; all opaque
struct KeySlot {
    id: SlotId, kind: SlotKind /* passphrase, recovery_key, security_key, password */, scheme: Scheme, label: Label,
    kdf: Option<KdfParams>, prf_salt: Option<PrfSalt>, credential_id: Option<CredentialId>, rp_id: Option<RpId>, wrap: Wrap,
    salt: Option<Salt>, password_record: Option<Vec<u8>>, // password slots only: HKDF salt, SHA-256 of the record's credential identifier
    stale: bool,                                          // worked out on read, never stored (ADR-016)
    last_used_at: Option<DateTime<Utc>>, created_at, updated_at,
}
struct VaultStatus { kid: Kid, epoch: i64 }
```

`Challenge::attempt(code_hashes, now, max_attempts)` is the redemption rule every repository applies inside its transaction: an open challenge (not consumed, not expired, fewer than `max_attempts` wrong codes) whose code hash matches one of the presented hashes (one per accepted secret, each compared in constant time) is redeemed; otherwise the wrong code counts once.

### Principal

What a verified request carries, built from the database on every request (never from a cached claim):

```rust
struct Principal {
    user_id: UserId, username: Username, role: Role,
    session_id: Option<SessionId>,   // None for a caller verified by a provider token
    assurance: Assurance, method: AuthMethod, pending: bool,
    signed_in_at: Option<DateTime<Utc>>, // the session's creation; None without a session
    stepped_up_at: Option<DateTime<Utc>>, // the session's last step-up, while MFA is on
}
impl Principal {
    fn signed_in_within(&self, window: TimeDelta, now) -> bool; // signed in or stepped up within; false without a sign-in time
    fn has_role(&self, minimum: Role) -> bool;   // role >= minimum
    fn require(&self, minimum: Role) -> Result<(), AuthError>; // Forbidden otherwise
}
```

### Ports

Every async method returns `Result<_, AuthError>`; traits are `Send + Sync` and used as `Arc<dyn Trait>`.

```rust
trait Clock { fn now(&self) -> DateTime<Utc>; }
trait TokenIssuer { fn issue(&self) -> (SessionToken, TokenHash); fn hash(&self, token: &str) -> TokenHash; }

trait UserRepository {
    async fn get(&self, id: UserId) -> Result<Option<User>>;
    async fn get_many(&self, ids: &[UserId]) -> Result<Vec<User>>; // missing ids are left out
    async fn list(&self, page: Page) -> Result<(Vec<User>, u64)>;
    /// Applies only the fields set in `patch` (display name, role, disabled), so concurrent changes to
    /// different fields cannot overwrite each other; fails LastAdministrator in the same tx when no
    /// enabled admin would remain.
    async fn update(&self, id: UserId, patch: &UserPatch, at: DateTime<Utc>) -> Result<User>;
    async fn delete(&self, id: UserId) -> Result<bool>;  // same guard; UserInUse while referenced
    async fn count(&self) -> Result<u64>;
    async fn administrators(&self) -> Result<u64>; // active: approved, enabled; first-run setup while 0
    // Lockout state (see Brute-Force Protection). `Subject` is an account (`User(UserId)`) or a
    // username without one (`Name(Username)`, stored by its lowercase form).
    async fn reserve(&self, subject: &Subject, at, since, threshold: u32) -> Result<Reservation>; // one atomic statement
    async fn lock(&self, subject: &Subject, seen: Lockout, until) -> Result<bool>; // only while the state still holds `seen`
    async fn clear(&self, subject: &Subject, at) -> Result<Option<Lockout>>; // unless locked at `at`
    async fn unlock(&self, user: UserId) -> Result<()>;
    async fn prune(&self, since) -> Result<u64>; // stale states of usernames without an account
}
trait SessionRepository {
    async fn insert(&self, session: &Session) -> Result<()>;
    async fn find(&self, hash: &TokenHash) -> Result<Option<(Session, User)>>;     // joins users
    async fn touch(&self, id: SessionId, last_used_at, expires_at) -> Result<()>;
    async fn list(&self, user: UserId) -> Result<Vec<Session>>;
    async fn delete(&self, user: UserId, id: SessionId) -> Result<bool>;
    async fn delete_all(&self, user: UserId, except: Option<SessionId>) -> Result<u64>;
    async fn purge_expired(&self, before: DateTime<Utc>) -> Result<u64>;
}
// Provider sign-in only (optional fields of `Ports`: `microsoft` and `oidc` verifiers, each required
// while its method is enabled, and `identities` while either is).
trait IdentityVerifier { async fn verify(&self, token: &str, now) -> Result<Identity>; } // Unauthorized for any invalid token; OpenID Connect identities carry the `nonce` claim
trait IdentityRepository {
    async fn find(&self, key: &IdentityKey) -> Result<Option<User>>;
    /// One transaction under an advisory lock on the identity: a link that exists by then is
    /// returned with `false`; otherwise insert the user (pending when asked) and the link.
    async fn link(&self, key: &IdentityKey, user: NewUser, pending: bool) -> Result<(User, bool)>;
    /// First-run setup: under the `register` lock, while no active administrator exists, the
    /// user becomes an approved administrator; Forbidden otherwise.
    async fn claim(&self, user: UserId, at) -> Result<User>;
}
// OpenID Connect sign-in only (optional field `replays` of `Ports`, required while `oidc` is enabled).
trait ReplayRepository {
    /// Atomically records `hash` until `until`; false while another live record holds it.
    async fn take(&self, hash: &TokenHash, until, now) -> Result<bool>;
    async fn release(&self, hash: &TokenHash) -> Result<()>;                          // after a failed exchange
    async fn purge(&self, before) -> Result<u64>;
}
// Email sign-in only (optional fields of `Ports`, all required while `email` is enabled; the
// facade fills `keyed` with `HmacHasher` under its `crypto` feature).
trait Mailer { async fn send(&self, mail: &Mail) -> Result<()>; } // `rsauth::smtp::SmtpMailer` (feature `smtp`), or the application's own: a provider API, a queue
trait KeyedHasher { fn hash(&self, key: &[u8], message: &str) -> TokenHash; }    // HMAC-SHA256 in rsauth-crypto
trait EmailRepository {
    async fn account(&self, email: &Email) -> Result<Option<User>>;                    // by verified address only
    /// Under advisory locks on the account (a change) and the mailbox: unless `limit`
    /// challenges of the mailbox (`Email::mailbox`, without `+tag`), or for a change `limit`
    /// changes of the account, were created after `since`, supersede the open challenges of the
    /// same key and insert this one (`true`).
    async fn issue(&self, challenge: &Challenge, since, limit: u32) -> Result<bool>;
    async fn redeem(&self, key: &ChallengeKey, codes: &[TokenHash], at, max: u32) -> Result<Option<Challenge>>; // Challenge::attempt in one transaction
    async fn redeem_link(&self, purpose: Purpose, tokens: &[TokenHash], at, max: u32) -> Result<Option<Challenge>>; // the link token of a sign_in or recover challenge; another purpose never matches
    async fn enroll(&self, user: NewUser, email: &Email, pending: bool) -> Result<(User, bool)>; // account with a verified address; an existing one wins
    async fn verify(&self, user: UserId, email: &Email, at) -> Result<User>;          // EmailTaken when another account verified it
    async fn promote(&self, user: UserId, at) -> Result<User>;                        // first-run setup, as `IdentityRepository::claim`
    async fn purge(&self, before) -> Result<u64>;
}
// Key vault only (optional fields `vaults` and `digest` of `Ports`, both required while `AUTH_VAULT` is on; the facade fills `digest` with `ShaDigest` under its `crypto` feature).
trait VaultRepository {
    async fn find(&self, user: UserId) -> Result<Option<Vault>>;                       // slots sorted by id
    async fn status(&self, user: UserId) -> Result<Option<VaultStatus>>;               // key id and epoch, no slots
    async fn insert(&self, vault: &Vault) -> Result<bool>;                            // one transaction; false when the user has a vault
    async fn save(&self, vault: &Vault, epoch: i64) -> Result<bool>;                  // header and whole slot set, only while the stored epoch is `epoch`
    async fn delete(&self, user: UserId, epoch: i64) -> Result<bool>;                 // only while the stored epoch is `epoch`
    async fn touch(&self, user: UserId, slot: SlotId, at: DateTime<Utc>) -> Result<bool>; // last_used_at; the epoch stays
}
trait Digest { fn sha256(&self, data: &[u8]) -> [u8; 32]; }                           // SHA-256 in rsauth-crypto (`ShaDigest`); the core compares the proof's hash with the verifier in constant time
// Two-factor authentication only (optional fields `mfa` and `mfa_crypto` of `Ports`, both required while `AUTH_MFA` is on; the facade fills them with `SqlxMfaRepository` and `MfaCipher`).
trait MfaRepository {
    async fn factors(&self, user) -> Result<Factors>;                                 // confirmed authenticator, unused recovery codes
    async fn totp(&self, user) -> Result<Option<TotpFactor>>;                          // confirmed or not
    async fn begin(&self, factor: &TotpFactor) -> Result<bool>;                       // insert or replace an unconfirmed one; false while one is confirmed
    async fn confirm(&self, seen: &TotpFactor, step: i64, secret: Option<&[u8]>, at) -> Result<bool>; // only while `seen` is unchanged, unconfirmed, and `last_step < step`
    async fn advance(&self, user, step: i64, secret: Option<&[u8]>) -> Result<bool>;  // only while confirmed and `last_step < step` (one statement: no replay)
    async fn remove(&self, user, keep: bool) -> Result<Removal>;                      // the authenticator, and the recovery codes when no key remains; `keep` refuses the last primary factor
    async fn replace_codes(&self, user, hashes: &[TokenHash], at) -> Result<bool>;    // only while a primary factor (authenticator or key) exists
    async fn redeem_code(&self, user, hashes: &[TokenHash], at) -> Result<bool>;      // one unused match, only while a primary factor exists
    async fn delete_codes(&self, user) -> Result<u64>;
    async fn issue(&self, challenge: &MfaChallenge) -> Result<()>;
    async fn challenge(&self, hash: &TokenHash, at) -> Result<Option<MfaChallenge>>;  // unexpired only
    async fn consume(&self, hash: &TokenHash, at) -> Result<bool>;                    // deletes an unexpired challenge; false if gone
    async fn reserve(&self, user, at, since, threshold) -> Result<Reservation>;       // the lockout steps of `UserRepository`, in `auth.mfa_failures`
    async fn lock(&self, user, seen: Lockout, until) -> Result<bool>;
    async fn clear(&self, user, at) -> Result<Option<Lockout>>;
    async fn step_up(&self, user, session: SessionId, method: AuthMethod, at) -> Result<bool>; // aal2, stepped_up_at, the factor added to methods
    async fn purge(&self, expired, stale) -> Result<u64>;                             // challenges expired before `expired`, unconfirmed authenticators created before `stale`
}
trait MfaCrypto {                                                                     // `MfaCipher` in rsauth-crypto
    fn seal(&self, key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> Vec<u8>;          // XChaCha20-Poly1305, random nonce first
    fn open(&self, key: &[u8; 32], sealed: &[u8], aad: &[u8]) -> Option<Vec<u8>>;
    fn hmac_sha1(&self, key: &[u8], message: &[u8]) -> [u8; 20];                       // TOTP; the core truncates (RFC 4226)
    fn hmac_sha256(&self, key: &[u8], message: &[u8]) -> [u8; 32];                     // recovery code hashes
    fn random(&self) -> [u8; 32];
}
// Security keys only (optional fields `passkeys` and `webauthn` of `Ports`, both required while `AUTH_MFA_WEBAUTHN` is on; the facade fills them with `SqlxPasskeyRepository` and, with its `webauthn` feature, `WebAuthnVerifier`).
trait PasskeyRepository {
    async fn list(&self, user) -> Result<Vec<Passkey>>;                               // oldest first
    async fn add(&self, key: &Passkey, max: usize, enrollment: Option<&TokenHash>) -> Result<Added>; // one transaction under the account lock: count, unique credential id, and with `enrollment` the challenge consumed and no primary factor yet
    async fn rename(&self, user, id: PasskeyId, label: &str) -> Result<bool>;
    async fn remove(&self, user, id: PasskeyId, keep: bool) -> Result<Removal>;       // and the recovery codes when no primary factor remains
    async fn used(&self, seen: &Passkey, sign_count: u32, backup_state: bool, at) -> Result<bool>; // only while the stored counter is `seen.sign_count`
    async fn start(&self, ceremony: &Ceremony) -> Result<()>;                         // one open ceremony per account and purpose: replaces an older one
    async fn take(&self, user, purpose: CeremonyPurpose, binding: &[u8], at) -> Result<Option<Ceremony>>; // deletes and returns an open matching ceremony
}
// Password sign-in only (optional fields `opaque_records` and `opaque` of `Ports`, both required while `password` is enabled; the facade fills them with `SqlxOpaqueRepository` and, with its `opaque` feature, `rsauth_opaque::Server`).
trait OpaqueServer {                                                                  // stateless; every call gets the setup (`AUTH_OPAQUE_SETUP`)
    fn suite(&self) -> &'static str;                                                  // `opaque-v1`, stored in every record
    fn public_key(&self, setup: &[u8]) -> Result<Vec<u8>>;
    fn register(&self, setup: &[u8], request: &[u8], identifier: &[u8]) -> Result<Option<Vec<u8>>>; // None: the request does not parse
    fn record(&self, upload: &[u8]) -> Option<Vec<u8>>;
    fn start(&self, setup: &[u8], record: Option<&[u8]>, request: &[u8], identifier: &[u8]) -> Result<Option<(Vec<u8>, Vec<u8>)>>; // (state, response); a fake record without one
    fn finish(&self, state: &[u8], finalization: &[u8]) -> bool;
}
trait OpaqueRepository {
    async fn find(&self, username: &Username) -> Result<Option<(User, Option<OpaqueRecord>)>>;
    /// One transaction: pg_advisory_xact_lock(<fixed key>), count active administrators, insert the
    /// user and its record. With none the new user becomes `administrator` (only if
    /// `policy.setup_token_ok`); otherwise `policy.registration` must not be `off`, the role is
    /// `user`, and the account is pending under `pending`. Decided inside the lock, so two
    /// concurrent first registrations produce exactly one administrator.
    async fn sign_up(&self, user: NewUser, record: NewRecord, policy: RegisterPolicy) -> Result<User>;
    async fn save(&self, user: UserId, record: NewRecord) -> Result<()>;               // insert or replace, delete any enrollment, in one transaction under the user row lock
    async fn invite(&self, user: NewUser, enrollment: &OpaqueEnrollment) -> Result<User>; // an account without a credential, with its enrollment
    async fn reset(&self, enrollment: &OpaqueEnrollment) -> Result<()>;               // delete record and old enrollment, store the new one, one transaction under the row lock
    async fn offer(&self, enrollment: &OpaqueEnrollment) -> Result<()>;               // store the new enrollment in place of an old one, keep the record (password recovery)
    async fn enrollment(&self, hash: &TokenHash, at) -> Result<Option<(User, OpaqueEnrollment)>>; // an unexpired enrollment, not spent
    async fn enroll(&self, user: UserId, hash: &TokenHash, record: NewRecord) -> Result<bool>; // spends the enrollment and stores the record atomically; false when spent, replaced, or expired
    async fn start(&self, state: &OpaqueState) -> Result<()>;
    async fn take(&self, hash: &TokenHash, purpose: OpaquePurpose, at) -> Result<Option<OpaqueState>>; // deletes and returns an unexpired state of that purpose
    async fn purge(&self, before) -> Result<u64>;                                     // expired states and expired enrollments
    async fn identifier(&self, user: UserId, suite: &str, keys: &[String]) -> Result<Option<Vec<u8>>>; // the credential identifier of a record of this suite under one of these server keys; the vault binds password slots to its digest (ADR-016)
    async fn count(&self, suite: &str, server_key: &str) -> Result<u64>;            // records of this suite under this server key (ADR-017)
    async fn rekey(&self, user: UserId, from: &str, record: NewRecord) -> Result<bool>; // replace the record only while it is still under `from`, under the row lock; false otherwise
}
trait PasskeyVerifier {                                                               // `WebAuthnVerifier` in rsauth-webauthn
    fn register(&self, expected: &Expectation, response: &Attestation) -> Result<NewCredential, Rejection>;
    fn authenticate(&self, expected: &Expectation, response: &Assertion, public_key: &[u8]) -> Result<Verified, Rejection>;
}
```

`RegisterPolicy` holds what the service decided before the lock (`registration`, the setup token check result) and `decide` returns an `Admission` (role, and whether the account is pending); the repository repeats the count of active administrators inside the lock and returns `SetupRequired` or `RegistrationClosed` when the state changed. `UserPatch::approve` clears `pending_since`. `administrators()` has a default (any account counts as one) so implementations written for 0.1 keep compiling.

The rules the repositories apply inside their transactions are defined in core so every implementation shares them: `RegisterPolicy::decide(count)` (first administrator), `User::ensure_admin_remains(next, others)` (last-administrator guard), and `Lockout::reserve` / `Lockout::lock` / `Lockout::holds` / `Lockout::is_stale` (the lockout steps). The services receive their adapters bundled as `Ports`.

### Services

| Service | Operations |
| --- | --- |
| `AuthService` | Holds the services of the enabled methods (`opaque()`, `microsoft()`, `oidc()`, `email()`, and `session_service()` while `password`, `oidc`, or `email` is on) and what they share: `setup_status()` (needs setup, who may register, methods, password recovery), `identify(bearer)` (a token with `.` goes to Microsoft sign-in, any other to the session lookup, each only while its method is on; pending accounts included) and `verify(bearer)` (the same, refusing pending accounts), `me`, `update_profile(display_name)`, `approve(id)` and `reject(id)` (the application's decision on a pending account; reject deletes it), `recovery()` and `signup()` (while they are on), `user(id)` and `users(ids)` (account reads without a caller, for background work), `purge` |
| `SessionService` | Built while `password`, `oidc`, or `email` is enabled; the sessions these methods issue: `verify(token)` (hash, load session plus user, reject expired, disabled, or deleted, and sessions established with a method that is now off; slide `last_used_at` at most hourly), `logout(principal)`, `list`, `revoke(session_id)`, `revoke_others`, `purge` (expired sessions) |
| `OpaqueService` | Password sign-in, built only while `password` is enabled ([OPAQUE Password Authentication](#opaque-password-authentication)): `login_start(username, request, client)` and `login_finish(login, finalization, client)` (a `SignIn` outcome: a session, or the second step while `AUTH_MFA` is on), `register_start(username, request)` and `register_finish(registration, display_name, setup_token, record, client)`, `change_start(principal, credential_request, registration_request, client)` and `change_finish(principal, change, finalization, record, client)` (revokes other sessions; a wrong current password counts toward the lockout and fails as a validation error on `current`), `enroll_start(enrollment, request)` and `enroll_finish(registration, record)` (an administrator's enrollment token), `server_key()`, `suite()`, `purge` (expired states and enrollments, and the failure records of unknown usernames that no longer count). `register_start` and `enroll_start` have no rate limit of their own: run `auth.limiter().check` first without axum |
| `MicrosoftService` | Built only while `microsoft` is enabled: `verify(token)` (the verifier checks the token; the linked account is loaded, or created on the first sign-in; a disabled account is refused), `setup(principal, setup_token)` (first administrator) |
| `OidcService` | Built only while `oidc` is enabled: `sign_in(id_token, nonce, client)` (the verifier checks the ID token; its `nonce` must equal the one given; the token's hash is recorded in `ReplayRepository`, refused if already there; the linked account is loaded, or created on the first sign-in; a disabled account is refused; then a session with `methods` `{oidc}`; a failed exchange releases the record), `setup(principal, setup_token)` (first administrator, for callers signed in with `oidc`), `purge` (records of exchanged tokens past their lifetime), `config()` |
| `EmailService` | Built only while `email` is enabled: `start(email, client)` and `change(principal, email, client)` (validate and check the per-IP start limit, then return a `Delivery` whose `send()` stores the challenge and calls the `Mailer` after the client got its answer; `change` also needs a sign-in within `AUTH_RECENT_SIGNIN_MINUTES`, `REAUTH_REQUIRED` otherwise, and an approved account), `verify_code(email, code, client)` and `verify_token(token, client)` (redeem a sign-in challenge; the account with the verified address, or a new one by `AUTH_EMAIL_NEW_ACCOUNTS`; then a session with `methods` `{email}`), `confirm(principal, code, client)` (the address becomes the caller's verified email), `setup(principal, setup_token)` (first administrator), `purge` |
| `VaultService` | Built only while `AUTH_VAULT` is on ([Key Vault](#key-vault)): `status(user)` (key id and epoch, for application servers), `get(principal)`, `create(principal, input)` (needs a sign-in within `AUTH_RECENT_SIGNIN_MINUTES`, `REAUTH_REQUIRED` otherwise), `change(principal, change)` (adds, replaces, removes slots), `rotate(principal, rotation)`, `disable(principal, epoch, proof)`, `used(principal, id)`; every write but `used` checks the proof, then the epoch; pending accounts are refused |
| `RecoveryService` | Built only while `password` and `email` are enabled, `AUTH_PASSWORD_RECOVERY_URL` is set ([Sign-In Methods](#sign-in-methods)): `forgot(email, client)` (validates, counts the start against the client IP, returns a `Delivery` that mails a `recover` challenge only to an enabled account with a password whose verified address it is), `reset_token(token, client)` and `reset_code(email, code, client)` (redeem the challenge once and offer the account an OPAQUE enrollment, keeping the old password until the enrollment replaces it; the answer is an `Enrollment`), reached through `RsAuth::recovery()` and `AuthService::recovery()` |
| `MfaService` | Built only while `AUTH_MFA` is on ([Two-Factor Authentication](#two-factor-authentication)): `verify(challenge, code, client)` (second step of a sign-in: a session with `aal2`), `step_up(principal, code, client)`, `begin(principal)` and `confirm(principal, code, client)` (enroll an authenticator), `enroll(challenge)` and `finish(challenge, code, client)` (enrollment a required role must do before its session), `remove(principal, code, client)`, `generate(principal, code, client)` and `clear(principal, code, client)` (recovery codes), `summary(user)`, `purge`; while `AUTH_MFA_WEBAUTHN` is on also `sign_in_options(challenge, client)`, `step_up_options(principal)`, `register_options(principal, passkey)` and `register(principal, attestation, label, passkey)` (with `passkey`, a discoverable key that verifies the user, stored as a sign-in passkey; `METHOD_DISABLED` while `passkey` is off), `enroll_options(challenge, client)` and `enroll_key(challenge, attestation, label, client)`, `passkeys(principal)`, `rename(principal, id, label)`, and `remove_key(principal, id, proof, client)`, and while `AUTH_MFA_ADMIN_RESET` is on `reset(actor, id)` (an administrator with step-up clears another account's second factors and revokes its sessions), and `verify`, `step_up`, and the changes take a code or an assertion (`impl Into<MfaProof>`); `OpaqueService::login_finish` and `EmailService::redeem_code` / `redeem_token` return the `SignIn` outcome (`Session`, `MfaRequired`, `EnrollmentRequired`) |
| `PasskeyService` | Built only while `passkey` is enabled ([ADR-015](../adr/015-passkey-sign-in.md)); needs `AUTH_MFA` and `AUTH_MFA_WEBAUTHN`: `begin(client)` (a ceremony in `auth.passkey_challenges` for 5 minutes, bound to no account; a `PasskeyStart` with its token and request options without `allowCredentials`, user verification required) and `finish(token, assertion, client)` (takes the ceremony once, finds the sign-in passkey by credential id, checks the signature, then user verification from the signed flags, the stored user handle, a rising counter, and unchanged backup eligibility, where only a verified assertion that breaks one of these rules counts toward the second-step lockout, which never refuses one that passes; every failure answers `PASSKEY_REJECTED`; a disabled account is refused after a valid assertion; then a session with `methods` `{passkey}` at `aal2`), `purge`, reached through `RsAuth::passkey()` and `AuthService::passkey()` |
| `AdminService` | `list`, `get`, `update` (role, disabled, display name; every change revokes that user's sessions while `password` or `oidc` is on), `approve`, `reject`, `delete`, and while password sign-in is on `invite` (an account without a credential), `enroll` (a password reset to an enrollment), both returning an `Enrollment` token, and `unlock`; refuses to remove, disable, or demote the last active administrator; caller must be `administrator` |
| `SignupService` | Built only while `AUTH_SIGNUP_LINK_URL` is set ([ADR-014](../adr/014-self-signup.md)); needs `Ports::signups` and `Ports::mailer`: `request(principal, input, client)` (a pending account's contact address and note; stores the request with two fresh single-use tokens and returns a `Notice` that mails the administrators, or `AUTH_SIGNUP_NOTIFY`, the Approve and Reject links), `review(token, caller)` (the request a token belongs to; spends nothing), `decide(token, caller)` (approves or deletes the account; one decision per request), `approve(id)` and `reject(id)` (the administration API's, with the mail to the person); review and decide always need a signed-in active administrator |
| `LoginGuard` | Brute-force protection; see [Brute-Force Protection](#brute-force-protection) |
| `RateLimiter` | In-memory token buckets per client IP for the public routes |

Rules:

- Unknown usernames get a fake OPAQUE record and the same "Invalid username or password." error, so answers, timing, and messages do not reveal accounts.
- Disabled users cannot sign in and their sessions stop verifying immediately.
- Sessions slide for `session_ttl` (30 days) up to `session_max` (90 days) from creation.
- While no active administrator exists (approved and enabled), the first one needs the setup token (configured, or 32 random bytes generated at startup and logged once), with password registration or the Microsoft, OpenID Connect, or email setup route. Comparison is constant-time. After that, registration follows `AUTH_REGISTRATION` and creates `user` accounts only: refused (`off`), pending until approved (`pending`), or active (`open`). Pending accounts do not end setup.

### Sign-In Methods

`AUTH_METHODS` (default `password`) decides at startup which methods run; [ADR-003](../adr/003-sign-in-methods.md) records why.

- **Isolation.** A method that is off has no service object (so no OPAQUE setup, no verifier, no key fetch), no routes (its paths answer like any unknown path), and no token checks: `AuthService::identify` refuses its kind of token before reading it. A session verifies only while every method it was established with is on (it verifies again if that method is turned back on within its lifetime), and while password sign-in is off administration touches no password: invite, enroll, and unlock are not mounted and fail with `METHOD_DISABLED`. Core tests seal the ports of a disabled method and fail if any is called.
- **Token kinds.** Session tokens are base64url without `.`; Microsoft access tokens are JSON Web Tokens (`header.payload.signature`). The guard reads up to 16 KiB. OpenID Connect ID tokens are never bearer tokens: they are exchanged once at `POST /auth/oidc/session`.
- **Microsoft tokens** are checked on every request by `rsauth-microsoft`: RS256 only, a key from the tenant's key set by `kid` (keys fresh for a day, then answering while one refresh runs behind them; an unknown `kid` refreshes at most once per five minutes with one fetch for concurrent requests, in a task a cancelled request cannot abort; stored keys are used up to three days while refreshes fail), then `ver` `2.0`, `iss` `https://<host>/<tenant-id>/v2.0`, `tid`, `aud` (client id, `api://<client-id>`, extras), `azp` among `AUTH_MICROSOFT_CLIENTS` when that list is set, `exp` and `nbf` with 60 seconds of skew, `scp` containing the configured scope (app-only tokens fail), and a GUID `oid`. Claims are read only after the signature checks out. Any failure is `Unauthorized`, logged at debug level as `rsauth.microsoft.token-rejected` with a reason. Keys that cannot be fetched at all are an internal error (`rsauth.microsoft.keys.unavailable`).
- **OpenID Connect ID tokens** ([ADR-005](../adr/005-openid-connect.md)) are checked once, at the exchange, by `rsauth-oidc`. The verifier reads `<issuer>/.well-known/openid-configuration`, requires its `issuer` to equal the configured one exactly, and fetches the key set from its `jwks_uri` only on the issuer's origin (or the URL pinned in `AUTH_OIDC_KEYS_URL`), with the same caching, refresh, size, and timeout rules as Microsoft. The header's `alg` must be in `AUTH_OIDC_ALGORITHMS` (default `RS256`, `ES256`; `none` and `HS*` are refused at configuration and again at parsing), the key is the one `kid` names and must fit the algorithm, and claims are read only after the signature checks out: `iss` exactly (the issuer or one of `AUTH_OIDC_ISSUER_ALIASES`), `aud` containing the client id, `azp` required with several audiences and equal to the client id when present, `exp`, `nbf`, and `iat` with `AUTH_OIDC_CLOCK_SKEW_SECS` (60), `iat` no older than `max_age` (ten minutes), `sub` of 1 to 255 characters, and `hd` one of `AUTH_OIDC_HOSTED_DOMAINS` when any are set. `OidcService` then requires the identity to belong to the configured issuer (also from a custom verifier), compares the `nonce` claim with the nonce the client sent, in constant time, and refuses a token any instance already exchanged (`auth.oidc_exchanges`, inserted if absent before the session is created and deleted again when the exchange fails). Any failure is `Unauthorized`, logged at debug level as `rsauth.oidc.token-rejected`; keys that cannot be fetched are `rsauth.oidc.keys.unavailable`. Only `https` issuers, or `http` to the loopback host.
- **Accounts.** `auth.identities` links (provider, tenant, subject) to an account: (`microsoft`, tenant id, object id) or (`oidc`, issuer, `sub`). The first token of a person without one creates an account with role `user`: the username from `preferred_username` (OpenID Connect; its local part when it holds an `@`) or the email's local part (`jane.doe@...` becomes `jane_doe`, then `jane_doe_2` and so on, then random suffixes while taken) and the display name from `name`. It is pending unless `AUTH_MICROSOFT_NEW_ACCOUNTS=active` (or `AUTH_OIDC_NEW_ACCOUNTS=active`). Email and name never select an account.
- **Email** ([ADR-006](../adr/006-email-sign-in.md)). One challenge per start: an 8-character Crockford base32 code (40 bits, `ABCD-EFGH`, read leniently) and a 256-bit link token, stored as HMAC-SHA256 hashes keyed by `AUTH_EMAIL_SECRET` (the code's with its address or account id; `AUTH_EMAIL_SECRET_PREVIOUS` still verifies during a rotation), valid for `AUTH_EMAIL_TTL_MINUTES` (15) and once. Five wrong codes end the challenge's code, but not its link (a 256-bit token, so guesses cannot cancel the mail); a new challenge supersedes the address's earlier ones. `start` answers the same `202` for every address before anything depends on the address, and a challenge row is stored for every address, mailed or not. Every failed redemption is `401 INVALID_CODE`. The link opens a page of the application, which POSTs the token only when the person presses a button, so mail scanners consume nothing. Sign-in finds the account by its verified `email` only; any account with one (password accounts too) can sign in by email, and signed-in people confirm an address with `change` and `confirm`. `change` needs a session created within `AUTH_RECENT_SIGNIN_MINUTES` (10) (`401 REAUTH_REQUIRED`; callers without a session, as with Microsoft sign-in, always get it) and an approved account, and is limited per client IP, per mailbox, and per account (`AUTH_EMAIL_PER_HOUR` changes an hour), so it cannot mail arbitrary addresses at volume, also while new accounts are `off`. The per-address limit counts by mailbox: `jane+tag@example.com` counts as `jane@example.com` (for the limit only; identity keeps the address as given). New accounts follow `AUTH_EMAIL_NEW_ACCOUNTS` (`off`, `pending`, `open`), with the username from the address's local part. The password lockout is not touched. Codes, tokens, links, and full addresses are never logged.
- **Password recovery** ([ADR-013](../adr/013-smtp-mailer.md)). `RecoveryService` shares email sign-in's challenges (`auth.email_challenges`, purpose `recover`, bound to the account), delivery slots, per-IP and per-mailbox limits, and failure counts. `forgot` mails a code and a link (`AUTH_PASSWORD_RECOVERY_URL` with `#token=<token>`) only to an enabled account with a password whose verified address it is. `reset_token` or `reset_code` redeems the challenge once, checks that the address is still the account's verified one, and offers the account an OPAQUE enrollment (`OpaqueRepository::offer`): the old password stays until the enrollment is used, every session is revoked, the lockout is cleared, and open second-step challenges end. The answer is an `Enrollment` valid for `AUTH_EMAIL_TTL_MINUTES`; the client registers the new password with it at `/auth/opaque/enroll/start` and `/finish`. Second factors stay, so the next sign-in still asks for one.
- **Pending accounts.** The guard answers them `403 ACCOUNT_PENDING`, except `GET /auth/me`, `POST /auth/logout`, the Microsoft and OpenID Connect setup routes, and application routes behind `guard().admit_pending()` (`AuthUser::pending` tells). `guard().optional()` treats them, and disabled accounts, as anonymous. `AuthService::verify` refuses them too (`ACCOUNT_PENDING`); `AuthService::identify` returns them, for code that decides itself. The application approves with `AuthService::approve` (or rejects with `AuthService::reject`); an administrator with `POST /admin/users/{id}/approve` or `/reject`. With self-signup on ([ADR-014](../adr/014-self-signup.md)), a pending account of any method tells the administrators who it is with `POST /auth/signup`, and they decide from the mailed links. Approving an account that is not pending changes nothing. Pending administrators do not count as administrators.
- **Delete versus disable.** Deleting a provider-linked account removes its link, so the person's next sign-in creates a new account (pending by default). To keep someone out, disable the account or remove them at the provider. Removing someone at an OpenID Connect provider does not end their RSAuth sessions.
- **Usernames** are first come, first served across methods: with open password registration, someone can take the username a Microsoft account would derive, which then gets a suffix. Accounts are never matched by username, so this cannot hand over an account, but administrators should not identify people by username alone.
- **First administrator with a provider.** `POST /auth/microsoft/setup` or `POST /auth/oidc/setup` with the setup token, while no active administrator exists, makes the caller an approved administrator (`IdentityRepository::claim`, under the same advisory lock as registration).

### Brute-Force Protection

Three layers, all on by default:

1. **Account lockout (persisted).** Every password check is reserved before it runs, in one atomic statement (`UPDATE ... WHERE <not locked and the window is not full> RETURNING`): the reservation counts the attempt as a failure and is refused while the account is locked or while `lockout_threshold` (default 5) failures, finished or still running, already fall inside the failure window (15 minutes). Concurrent attempts queue on the row, so a burst gets no more password checks than the threshold allows, and no OPAQUE work is spent on a refused one. A wrong password whose reservation reached the threshold locks the account until `now + lockout_duration`, but only while the stored state still holds the failures it saw (so concurrent failures lock once, and a correct password that finished first is not undone). The duration doubles with each consecutive lockout (`lockouts` counter): 15 minutes, 30, 60, and so on, capped at `lockout_max` (default 24 hours). While locked, login is refused **before** the password is checked, so even the correct password fails. A correct password clears `failed_count` and `lockouts` with a statement that leaves a locked account alone, so a lock that a concurrent failure set during the check still wins. Failures older than the window start a new count. An administrator can unlock an account, and an administrator password reset also unlocks it. Existing sessions stay valid during a lockout (the lock is about guessing, not compromise).
2. **Unknown usernames behave the same.** A username without an account goes through the same steps, with the same columns, in `auth.login_failures` (keyed by the lowercase username), so it locks after the same number of attempts on every instance and across restarts, with the same storage work per attempt, and lockout cannot be used to discover which usernames exist. Input that is not a valid username is never tracked by name (no account can have it, and it could only collide with a valid one); it still costs the dummy check. `AuthService::purge` deletes rows that no longer count: never locked and no failure inside the window. Rows of locked names stay, because their `lockouts` keep doubling the next lock exactly as an account's do.
3. **Per-IP limits (in memory, per instance).** Failed logins per client IP: 30 per 15 minutes, counted from the moment an attempt is admitted (running attempts count) and given back when its password proves right or it is refused before a check. Requests to the public routes (the OPAQUE sign-in, registration, and enrollment steps, `/auth/setup`, and the other methods' public routes) per client IP: 60 per minute (token bucket). Over either limit: `429` with `Retry-After`. These stop one client from locking out many accounts quickly.

A sign-in therefore costs, for a known and an unknown username alike: one lookup, one reservation statement, one password check, and on the threshold failure one lock statement.

The locked response is `429` with `Retry-After` and the code `ACCOUNT_LOCKED`, message "Too many failed sign-in attempts. Try again in N minutes." Logs: `rsauth.login.failed` (user id or `unknown`, client IP, count), `rsauth.login.locked` (user id, until), `rsauth.login.unlocked` (by administrator). Passwords and tokens are never logged.

Tradeoff: lockout lets an attacker who knows a username lock that person out temporarily. The capped, doubling duration, the per-IP limits, and the administrator unlock keep this bounded; the alternative (no lockout) allows unlimited slow guessing.

While `AUTH_MFA` is on, the second step has a lockout of its own (`auth.mfa_failures`, `AUTH_MFA_MAX_FAILURES` within the failure window lock it for `AUTH_MFA_LOCK_MINUTES`, doubled per consecutive lock up to a day, `429 MFA_LOCKED`), with the same atomic reservation. The password lockout does not slow the second step, since a correct password clears it; see [Two-Factor Authentication](#two-factor-authentication).

### Errors

`AuthError` variants carry human-readable messages and stable codes (dotted keys only for `Internal`). `AuthError::status` gives the HTTP status as a plain number, and `AuthError::public_message` the message clients see (the generic "An unexpected error occurred." for `Internal`, whose key and source belong in the log only), so applications on any framework answer the way the axum adapter does. The core depends on no HTTP crate for this:

| Variant | HTTP | Code |
| --- | --- | --- |
| `InvalidCredentials` | 401 | `INVALID_CREDENTIALS` |
| `Unauthorized` (missing, expired, or revoked token) | 401 | `UNAUTHORIZED` |
| `Forbidden` | 403 | `FORBIDDEN` |
| `Validation { field, message }` | 400 | `VALIDATION_ERROR` |
| `NotFound` | 404 | `ENTITY_NOT_FOUND` |
| `UsernameTaken` | 409 | `USERNAME_TAKEN` |
| `UserInUse` (an application row still references the account being deleted) | 409 | `USER_IN_USE` |
| `SetupRequired`, `RegistrationClosed` | 403 | same names, upper snake case |
| `LastAdministrator` | 422 | `LAST_ADMINISTRATOR` |
| `RateLimited { retry_after_secs }` | 429 + `Retry-After` | `RATE_LIMITED` |
| `AccountLocked { retry_after_secs }` | 429 + `Retry-After` | `ACCOUNT_LOCKED` |
| `AccountPending` (waits for approval) | 403 | `ACCOUNT_PENDING` |
| `InvalidCode` (an email code or link that is wrong, expired, used, or superseded) | 401 | `INVALID_CODE` |
| `EmailTaken` (another account verified the address) | 409 | `EMAIL_TAKEN` |
| `ReauthRequired` (the operation needs a sign-in within `AUTH_RECENT_SIGNIN_MINUTES`) | 401 | `REAUTH_REQUIRED` |
| `MfaRequired`, `MfaEnrollmentRequired` (a sign-in call without the outcome enum met an account that needs a second step) | 401 | `MFA_REQUIRED`, `MFA_ENROLLMENT_REQUIRED` |
| `MfaLocked { retry_after_secs }` (too many wrong second factors) | 429 + `Retry-After` | `MFA_LOCKED` |
| `StepUpRequired` (a sensitive operation needs a recent `aal2` session) | 401 | `STEP_UP_REQUIRED` |
| `LastFactor` (the role requires two-factor authentication) | 422 | `LAST_FACTOR` |
| `FactorExists` (an authenticator is already confirmed) | 409 | `FACTOR_EXISTS` |
| `MethodDisabled { method }` (Rust calls into a method that is off) | 403 | `METHOD_DISABLED` |
| `VaultExists` (the account already has a vault) | 409 | `VAULT_EXISTS` |
| `VaultMissing` (the account has no vault) | 404 | `VAULT_MISSING` |
| `VaultConflict` (the vault's epoch moved on since the client read it) | 409 | `VAULT_CONFLICT` |
| `ProofInvalid` (the proof of key possession does not match) | 403 | `PROOF_INVALID` |
| `LastSlot` (the change would remove the last key slot) | 422 | `LAST_SLOT` |
| `PasskeyRejected` (a passkey sign-in with an unknown, expired, or spent ceremony, a credential that is not a sign-in passkey, or an assertion that does not pass) | 401 | `PASSKEY_REJECTED` |
| `Internal { key, source }` | 500 | `INTERNAL_ERROR` |

Applications that have their own error type map `AuthError` with a `From` impl in their adapter layer. `401` answers also carry `WWW-Authenticate: Bearer`, and `429` answers `Retry-After` (`AuthError::retry_after_secs`).

### Request Helpers

What any HTTP framework needs from a request, as functions on plain strings and addresses in the core (re-exported by the facade), so no application rewrites security-relevant parsing:

- `bearer(authorization)` reads the token of an `Authorization` header value `Bearer <token>`: scheme in any letter case, at most 16 KiB, no whitespace inside; anything else is `None`. The caller passes the token to `AuthService::verify`, which rebuilds the `Principal` from the database.
- `client_ip(peer, forwarded_for, trusted_proxies)` resolves the client address: the peer address of the connection, or, when the peer is a trusted proxy, the nearest `X-Forwarded-For` hop that is not one (see Client IP under [HTTP](#http-rsauth-axum)). The result feeds `ClientInfo::new` and `RateLimiter::check`.
- The public operations (`setup_status`, `register`, `login`, `OidcService::sign_in`, `EmailService::start`, `verify_code`, `verify_token`) are rate limited per client IP by `RateLimiter::check` (`auth.limiter()`), which the caller runs first; the axum adapter does this in a layer over the public routes.

## Storage (`rsauth-postgres`)

All tables live in the Postgres schema `auth`. The library's migrations are embedded in the crate and tracked in `auth._sqlx_migrations` (`Migrator::dangerous_set_table_name` plus `create_schema("auth")`), so they never collide with the application's own `_sqlx_migrations`. Applications call `rsauth_postgres::migrate(&pool)` before their own migrations and may reference `auth.users (id)` from their tables.

The library takes a `PgPool`. It can be the application's pool (same database, separate schema, foreign keys possible) or a pool to another database (no cross-database foreign keys).

Column order follows the template's `postgres-column-alignment` rule. Constraints use `text` plus `CHECK` rather than enum types, so adding values later is a plain migration.

The repositories (`SqlxUserRepository`, `SqlxSessionRepository`) use runtime-checked queries, never the `query!` macros, so building needs no database. `register`, `update`, and `delete` run in one transaction that first takes `pg_advisory_xact_lock` on a fixed key (the ASCII bytes of `rustauth`, the library's earlier name, kept so that every release takes the same lock) and then locks the row, so the first-administrator decision and the last-administrator guard are serialized across connections and processes. `reserve`, `lock`, `clear`, `unlock`, and `prune` are single statements (`reserve` and `clear` read the stored state afterwards only when they refuse). Driver errors become `AuthError::Internal` with `rsauth.<table>.<operation>.failed` keys; a violation of the `lower(username)` unique index becomes `UsernameTaken`. Client IPs are bound as text and cast to `inet` (read back with `host(ip)`), so the crate needs no sqlx `ipnet` feature.

### `auth.users`

| Column | Type | Notes |
| --- | --- | --- |
| `created_at` | `timestamptz` | not null |
| `updated_at` | `timestamptz` | not null |
| `disabled_at` | `timestamptz` | null; set means the account cannot sign in |
| `last_failed_login_at` | `timestamptz` | null |
| `locked_until` | `timestamptz` | null; set and in the future means login is refused |
| `failed_login_count` | `integer` | not null, default 0 |
| `lockout_count` | `integer` | not null, default 0 |
| `id` | `uuid` | primary key |
| `username` | `text` | not null; unique index on `lower(username)` |
| `display_name` | `text` | not null |
| `role` | `text` | not null, `CHECK (role IN ('administrator','manager','user'))` |
| `pending_since` | `timestamptz` | null; set while an account a provider sign-in created waits for approval (added later, so it follows the other columns) |
| `email_verified_at` | `timestamptz` | null; when the owner proved they read mail sent to `email` (added later) |
| `email` | `text` | null, lowercase; unique index on `lower(email)` where verified (added later) |

### `auth.login_failures`

The lockout state of usernames without an account (see [Brute-Force Protection](#brute-force-protection)), with the same columns as on `auth.users`.

| Column | Type | Notes |
| --- | --- | --- |
| `last_failed_login_at` | `timestamptz` | null |
| `locked_until` | `timestamptz` | null |
| `failed_login_count` | `integer` | not null, default 0 |
| `lockout_count` | `integer` | not null, default 0 |
| `username` | `text` | primary key; the lowercase username |

### `auth.identities`

Links between identity provider accounts and `auth.users`, by the provider's stable ids.

| Column | Type | Notes |
| --- | --- | --- |
| `created_at` | `timestamptz` | not null |
| `user_id` | `uuid` | not null, references `auth.users` on delete cascade; index |
| `provider` | `text` | `CHECK (provider IN ('microsoft','oidc'))`; primary key with `tenant` and `subject` |
| `tenant` | `text` | Microsoft tenant id (`tid`), or the OpenID Connect issuer URL |
| `subject` | `text` | Microsoft object id (`oid`), or the OpenID Connect `sub` |

### `auth.email_challenges`

Mailed email sign-in, address confirmation, and password recovery challenges ([ADR-006](../adr/006-email-sign-in.md)). Only hashes are stored.

| Column | Type | Notes |
| --- | --- | --- |
| `created_at` | `timestamptz` | not null; index with `mailbox` for the per-address limit, and with `user_id` for the per-account limit |
| `expires_at` | `timestamptz` | not null; index for purging |
| `consumed_at` | `timestamptz` | null; set when redeemed or superseded |
| `attempts` | `integer` | not null, default 0; wrong codes |
| `id` | `uuid` | primary key |
| `user_id` | `uuid` | null, references `auth.users` on delete cascade; set exactly for `change` and `recover` |
| `code_hash` | `bytea` | not null; HMAC-SHA256 (key `AUTH_EMAIL_SECRET`) of the code with its address or account id |
| `token_hash` | `bytea` | not null, unique; HMAC-SHA256 (key `AUTH_EMAIL_SECRET`) of the link token |
| `purpose` | `text` | not null, `CHECK (purpose IN ('sign_in','change','recover'))` |
| `email` | `text` | not null; the lowercase address mailed |
| `mailbox` | `text` | not null; the address without a `+tag`, which the per-address limit counts by |

### `auth.oidc_exchanges`

The OpenID Connect ID tokens already exchanged for a session, shared by every instance ([ADR-005](../adr/005-openid-connect.md)).

| Column | Type | Notes |
| --- | --- | --- |
| `expires_at` | `timestamptz` | not null; when the verifier could no longer accept the token (`iat` limit plus twice the clock skew); index for purging |
| `token_hash` | `bytea` | primary key; SHA-256 of the ID token |

### `auth.sessions`

| Column | Type | Notes |
| --- | --- | --- |
| `created_at` | `timestamptz` | not null |
| `last_used_at` | `timestamptz` | not null; written at most once per hour |
| `expires_at` | `timestamptz` | not null; index for purging |
| `id` | `uuid` | primary key |
| `user_id` | `uuid` | not null, references `auth.users` on delete cascade; index |
| `token_hash` | `bytea` | not null, unique |
| `assurance` | `text` | not null, `CHECK (assurance IN ('aal1','aal2'))` |
| `ip` | `inet` | null |
| `user_agent` | `text` | not null, default `''` |
| `methods` | `text[]` | not null; for example `{password}`, `{oidc}`, or `{email}` |

### `auth.totp_factors`

One authenticator per account ([ADR-008](../adr/008-two-factor-authentication.md)).

| Column | Type | Notes |
| --- | --- | --- |
| `created_at` | `timestamptz` | not null |
| `confirmed_at` | `timestamptz` | null until a code confirms it; only confirmed rows are factors |
| `last_step` | `bigint` | not null, default 0; the newest accepted time step (no replay) |
| `user_id` | `uuid` | primary key, references `auth.users` on delete cascade |
| `secret` | `bytea` | not null; a format version byte (`1`), the 8-byte id of the key that sealed it (`HMAC-SHA256(key, "rsauth.mfa.key-id")`), then the XChaCha20-Poly1305 nonce and ciphertext under that key (`AUTH_MFA_KEY`, or `AUTH_MFA_KEY_PREVIOUS` during a rotation), with the header and the account id as associated data; unknown versions and key ids are refused ([ADR-018](../adr/018-crypto-baseline.md)) |

### `auth.recovery_codes`

| Column | Type | Notes |
| --- | --- | --- |
| `created_at` | `timestamptz` | not null |
| `used_at` | `timestamptz` | null until redeemed |
| `user_id` | `uuid` | not null, references `auth.users` on delete cascade; primary key with `code_hash` |
| `code_hash` | `bytea` | HMAC-SHA256 of the code under a key derived from `AUTH_MFA_KEY` |

### `auth.mfa_challenges`

| Column | Type | Notes |
| --- | --- | --- |
| `created_at` | `timestamptz` | not null |
| `expires_at` | `timestamptz` | not null; index for purging |
| `user_id` | `uuid` | not null, references `auth.users` on delete cascade |
| `token_hash` | `bytea` | primary key; SHA-256 of the challenge token |
| `purpose` | `text` | not null, `CHECK (purpose IN ('verify','enroll'))` |
| `method` | `text` | not null; the first factor (`password`, `email`) |

### `auth.mfa_failures`

The lockout of the second step, with the columns of `auth.login_failures`.

| Column | Type | Notes |
| --- | --- | --- |
| `last_failed_at` | `timestamptz` | null |
| `locked_until` | `timestamptz` | null |
| `failed_count` | `integer` | not null, default 0 |
| `lockout_count` | `integer` | not null, default 0 |
| `user_id` | `uuid` | primary key, references `auth.users` on delete cascade |

The same migration adds `auth.sessions.stepped_up_at` (`timestamptz`, null). All four tables and the column exist whether or not `AUTH_MFA` is on; the migration is expand only.

### `auth.passkeys`

Security keys and passkeys, at most 10 per account ([ADR-009](../adr/009-security-keys.md)).

| Column | Type | Notes |
| --- | --- | --- |
| `created_at` | `timestamptz` | not null |
| `last_used_at` | `timestamptz` | null until the first accepted assertion |
| `sign_count` | `bigint` | not null, default 0, `CHECK` 0 to 4294967295; never goes back |
| `id` | `uuid` | primary key (`PasskeyId`, UUID v7) |
| `user_id` | `uuid` | not null, references `auth.users` on delete cascade; index |
| `backup_eligible` | `boolean` | not null; fixed at registration |
| `backup_state` | `boolean` | not null; as of the last use |
| `discoverable` | `boolean` | null when the browser did not report `credProps` |
| `credential_id` | `bytea` | not null, unique across accounts (`passkeys_credential_id_key`), 1 to 1023 bytes |
| `public_key` | `bytea` | not null; the COSE key as received |
| `aaguid` | `bytea` | not null, 16 bytes |
| `user_handle` | `bytea` | not null, 1 to 64 bytes; the 32-byte HMAC handle of the account (keys from before passkey sign-in: the account id's 16 bytes) |
| `label` | `text` | not null, 1 to 64 characters |
| `transports` | `text[]` | not null, default `{}` |
| `sign_in` | `boolean` | not null, default `false`; a passkey registered for sign-in |

### `auth.webauthn_challenges`

Open WebAuthn ceremonies, one per account and purpose, single use, 5 minutes.

| Column | Type | Notes |
| --- | --- | --- |
| `created_at` | `timestamptz` | not null |
| `expires_at` | `timestamptz` | not null; index for purging |
| `user_id` | `uuid` | not null, references `auth.users` on delete cascade; primary key with `purpose` |
| `purpose` | `text` | not null, `CHECK (purpose IN ('verify','step_up','register'))` |
| `binding` | `bytea` | not null; the challenge token hash or the session id the ceremony belongs to |
| `challenge` | `bytea` | not null; 32 random bytes |

Both tables exist whether or not `AUTH_MFA_WEBAUTHN` is on; the migration is expand only.

### `auth.passkey_challenges`

Open passkey sign-in ceremonies ([ADR-015](../adr/015-passkey-sign-in.md)), bound to no account, single use (`DELETE ... RETURNING`), 5 minutes. Exists whether or not `passkey` is enabled.

| Column | Type | Notes |
| --- | --- | --- |
| `created_at` | `timestamptz` | not null |
| `expires_at` | `timestamptz` | not null; index for purging |
| `token_hash` | `bytea` | primary key, 32 bytes; SHA-256 of the ceremony token |
| `challenge` | `bytea` | not null, 16 to 64 bytes |

### `auth.opaque_credentials`

One OPAQUE record per account, the only password credential ([ADR-011](../adr/011-opaque-password-authentication.md)).

| Column | Type | Notes |
| --- | --- | --- |
| `created_at` | `timestamptz` | not null; kept when the record is replaced |
| `changed_at` | `timestamptz` | not null; the last password change (the second factor's reuse window reads it) |
| `user_id` | `uuid` | primary key, references `auth.users` on delete cascade |
| `suite` | `text` | not null, `CHECK (suite IN ('opaque-v1'))`; a record of a suite the server does not run answers like a missing one |
| `server_key` | `text` | not null; the server's public key (base64url) when the record was made; indexed for the counts of a setup rotation |
| `identifier` | `bytea` | not null, 1 to 255 bytes; the random credential identifier the OPRF key derives from |
| `record` | `bytea` | not null, at most 4096 bytes; the client's registration upload, which the server cannot open |

### `auth.opaque_states`

The server's side of an OPAQUE exchange between its round trips, under the SHA-256 hash of the token the client got; taken (deleted) once, 60 seconds, purged when expired.

| Column | Type | Notes |
| --- | --- | --- |
| `created_at`, `expires_at` | `timestamptz` | not null; index on `expires_at` |
| `locked_until` | `timestamptz` | a lock this sign-in start set (its own proven finish lifts it) |
| `failures` | `integer` | not null, `>= 0`; the failures the start's reservation saw |
| `user_id` | `uuid` | references `auth.users` on delete cascade; null for an unknown username or a registration |
| `token_hash` | `bytea` | primary key, 32 bytes |
| `ip_window` | `timestamptz` | the start of the IP window the start reserved a failure in; set with `ip` |
| `purpose` | `text` | not null, `CHECK (purpose IN ('login','register','change','enroll','rekey-grant','rekey'))`; a `rekey-grant` state is a sign-in's grant to move its record (`AUTH_RECENT_SIGNIN_MINUTES`), a `rekey` state the registration that the grant started (60 seconds); each step takes only its own purpose |
| `username` | `text` | the username of a sign-in or registration |
| `identifier` | `bytea` | the credential identifier the finish stores or checks |
| `proved` | `bytea` | a rekey grant's or rekey's: the credential identifier of the record the sign-in proved, which the move replaces only while the account still has it |
| `state` | `bytea` | the OPAQUE server state of a sign-in or change |
| `enrollment` | `bytea` | 32 bytes; the enrollment hash an enrollment's finish spends |
| `ip` | `inet` | the IP key whose failure the start reserved; `CHECK ((ip IS NULL) = (ip_window IS NULL))` |

### `auth.opaque_enrollments`

An administrator's enrollment token for an account without a usable password ([ADR-011](../adr/011-opaque-password-authentication.md)); one per account (a new one replaces the old), spent once, deleted by any credential write, purged when expired.

| Column | Type | Notes |
| --- | --- | --- |
| `created_at` | `timestamptz` | not null |
| `expires_at` | `timestamptz` | not null; `AUTH_OPAQUE_ENROLL_HOURS` after `created_at`; index |
| `user_id` | `uuid` | primary key, references `auth.users` on delete cascade |
| `token_hash` | `bytea` | not null, unique, 32 bytes; SHA-256 of the token |

### `auth.signup_requests`

A pending account's request for approval ([ADR-014](../adr/014-self-signup.md)); one per account (a new request replaces it and its tokens), deleted with the account and once it is decided.

| Column | Type | Notes |
| --- | --- | --- |
| `created_at` | `timestamptz` | not null; the first request |
| `updated_at` | `timestamptz` | not null; the latest request |
| `expires_at` | `timestamptz` | not null; `AUTH_SIGNUP_TTL_DAYS` after `updated_at` |
| `user_id` | `uuid` | primary key, references `auth.users` on delete cascade |
| `verified` | `boolean` | not null; whether the sign-in method proved `email` |
| `method` | `text` | not null; `password`, `microsoft`, `oidc`, or `email` |
| `email` | `text` | where the person is told the decision |
| `note` | `text` | at most 1000 characters |
| `approve_hash` | `bytea` | not null, unique, 32 bytes; SHA-256 of the approve token |
| `reject_hash` | `bytea` | not null, unique, 32 bytes; SHA-256 of the reject token |

### `auth.vaults`

One row per account that has a vault ([ADR-007](../adr/007-e2ee-vault.md)); binary values are stored as the base64url text clients send, and the server never reads them.

| Column | Type | Notes |
| --- | --- | --- |
| `created_at` | `timestamptz` | not null |
| `updated_at` | `timestamptz` | not null |
| `epoch` | `bigint` | not null, `CHECK (epoch >= 1)`; guards every change |
| `user_id` | `uuid` | primary key, references `auth.users` on delete cascade |
| `kid` | `text` | not null; key id of the data key |
| `verifier` | `text` | not null; SHA-256 of the proof of key possession |
| `seal` | `text` | not null; the client's MAC over the header and slots |
| `scheme` | `text` | not null, `CHECK (scheme IN ('rsauth/v1'))`; how the client derives the key id, verifier, and seal ([ADR-018](../adr/018-crypto-baseline.md)) |

### `auth.vault_slots`

| Column | Type | Notes |
| --- | --- | --- |
| `created_at` | `timestamptz` | not null |
| `updated_at` | `timestamptz` | not null |
| `last_used_at` | `timestamptz` | null; not sealed |
| `kdf_memory` | `integer` | null; KiB, passphrase slots only |
| `kdf_passes` | `integer` | null; passphrase slots only |
| `kdf_lanes` | `integer` | null; passphrase slots only |
| `id` | `uuid` | not null; chosen by the client, so unique per vault only (primary key with `user_id`) |
| `user_id` | `uuid` | not null, references `auth.vaults (user_id)` on delete cascade |
| `kind` | `text` | not null, `CHECK (kind IN ('passphrase','recovery_key','security_key','password'))` (`password` from migration `20261218120000_add_vault_password_slots`) |
| `scheme` | `text` | not null |
| `label` | `text` | not null, default `''` |
| `kdf_alg` | `text` | null; with the other `kdf_*` columns, all set for a passphrase slot and all null otherwise (`CHECK`) |
| `kdf_salt` | `text` | null |
| `prf_salt` | `text` | null; with `credential_id`, both set for a security key slot and both null otherwise (`CHECK`) |
| `credential_id` | `text` | null; unique per vault where set |
| `wrap` | `text` | not null; `nonce.ciphertext` |
| `rp_id` | `text` | null; the relying party id of a security key slot's credential, never set on other kinds (`CHECK`) ([ADR-012](../adr/012-vault-security-keys.md)) |
| `salt` | `text` | null; the HKDF salt of a password slot; with `password_record`, both set for a password slot and both null otherwise (`CHECK`); migration `20261218120000_add_vault_password_slots` ([ADR-016](../adr/016-vault-password-slots.md)) |
| `password_record` | `bytea` | null; 32 bytes (`CHECK`), SHA-256 of the account's OPAQUE credential identifier when the slot was wrapped; not sealed |

Partial unique indexes allow one `passphrase` slot (`vault_slots_passphrase_key`) and one `password` slot (`vault_slots_password_key`) per account, and another keeps a security key credential to one slot (`vault_slots_credential_key`). The tables exist whether or not `AUTH_VAULT` is on. `auth.vault_epochs` (`user_id` primary key, `epoch`, `retired_at`) keeps the epoch of each account's last disabled vault, written in the transaction that deletes it, so a new vault starts above it.

## HTTP (`rsauth-axum`)

The axum adapter is the opt-in `axum` feature of the facade. It turns the services and the request helpers into routes, a guard layer, and extractors; applications on another framework build the same on the [request helpers](#request-helpers).

### Integration Shape

```rust
rsauth::migrate(&pool).await?;          // in the migrate step, before the application's migrations

let auth = RsAuth::builder()
    .pool(pool.clone())
    .config(AuthConfig::parse(&env)?)   // or build AuthConfig by hand
    .build()                            // checks the schema, wires crypto + postgres into core services
    .await?;                            // async: needs the database (schema check) and prepares the dummy hash

let (router, openapi) = OpenApiRouter::<AppState>::new()
    .nest("/api", auth.router()         // public + self-protected auth routes, OpenAPI documented
        .merge(app_routes.layer(auth.guard())))   // guard: 401 unless a valid bearer token
    .split_for_parts();
let app = router.with_state(app_state);
axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await?;

async fn handler(user: AuthUser) -> ... { user.require(Role::Administrator)?; ... }
```

- `auth.router::<S>()` returns a `utoipa_axum::router::OpenApiRouter<S>` for any application state `S`: the routes run on their own state (applied with `with_state`), so applications merge them into their own router and OpenAPI document without adding the auth services to their state. Schemas are named `rsauth.*` and operation ids `rsauth_*`, so they cannot collide with the application's; the signed-in routes use the `bearerAuth` security scheme.
- `auth.guard()` is a `tower` layer: it reads `Authorization: Bearer`, calls `AuthService::identify`, and inserts `AuthUser` (wrapping `Principal`) into request extensions; otherwise it answers `401` with the error body. A pending account gets `403 ACCOUNT_PENDING` unless `auth.guard().admit_pending()`. `auth.guard().require(Role::Manager)` answers `403` below a role; `auth.guard().optional()` also admits anonymous requests and stale tokens (but not storage failures), and treats pending and disabled accounts as anonymous. A request an outer guard verified is not verified again.
- `AuthUser` and `OptionalAuthUser` are extractors; `AuthUser::require(role)` checks a role in a handler. Used on a route without a guard in front, they answer `500` and log `rsauth.guard.missing`. (`RequireRole<const R>` would need const generics over an enum, which stable Rust lacks; the guard's `require` covers it.)
- Client IP: `client_ip` on the peer address from `ConnectInfo<SocketAddr>` (so the server must run with `into_make_service_with_connect_info`; without it per-IP limits are off and `rsauth.client.peer-unknown` is logged once). When the peer is in `trusted_proxies`, the `X-Forwarded-For` hops are read from the right (nearest proxy first) while they are trusted proxies too; the first untrusted hop is the client, or the left-most hop when all are trusted. Hops left of the first untrusted one are ignored, because the client could have written them.

### Routes

Relative to where the application mounts the router (for example `/api`):

Only the routes of the enabled methods are mounted (the Method column; `any` is always mounted; `vault` means `AUTH_VAULT=true`, `mfa` means `AUTH_MFA=true`, `webauthn` means `AUTH_MFA_WEBAUTHN=true` as well, `passkey` means `passkey` in `AUTH_METHODS` (which needs `webauthn`), `mfa-reset` means `AUTH_MFA_ADMIN_RESET=true` as well, `recovery` means password recovery is on, `signup` means self-signup is on, and `password` is password sign-in, always over OPAQUE). There is no route that takes a password: the OPAQUE routes carry only protocol messages.

| Route | Method | Auth | Purpose |
| --- | --- | --- | --- |
| `GET /auth/setup` | any | public | `{ needsSetup, registration, passwordRecovery, methods, oidc? }` for first-run and sign-in screens; `registration` is `off`, `pending`, or `open`; `oidc` is `{ name, issuer, clientId }` while `oidc` is on; `passwordRecovery` is `true` while password recovery is on (a sign-in screen offers "Forgot password") |
| `GET /auth/me` | any | user, pending too | current user (`pending` tells) |
| `PATCH /auth/me` | any | user | `displayName` |
| `GET /admin/users` | any | administrator | paginated list |
| `GET /admin/users/{id}` | any | administrator | one account |
| `PATCH /admin/users/{id}` | any | administrator | `displayName`, `role`, `disabled` (a password reset is `POST /admin/users/{id}/enroll`) |
| `POST /admin/users/{id}/approve` | any | administrator | approves a pending account; returns it; while self-signup is on, the person is told by mail |
| `POST /admin/users/{id}/reject` | any | administrator | deletes a pending account (`403` for others); `204`; while self-signup is on, the person is told by mail |
| `POST /auth/signup` | signup | user, pending too | `email`, `note` (both optional); stores the request and mails the administrators after the answer; `202`; `403` unless the account is pending |
| `POST /auth/signup/review` | signup | public, rate limited; signed-in administrator | `token`; returns `user`, `verdict` (`approve`, `reject`), `method`, `email`, `emailVerified`, `note`, `requestedAt`, `expiresAt`; spends nothing |
| `POST /auth/signup/decide` | signup | public, rate limited; signed-in administrator | `token`; approves or deletes the account and tells the person; returns `user` and `verdict`; `401 INVALID_CODE` for an unknown, expired, or spent token |
| `DELETE /admin/users/{id}` | any | administrator | `204` |
| `POST /auth/logout` | password, oidc, or email | user, pending too | revokes the current session; `204` (`403` for a caller without a session) |
| `POST /auth/opaque/login/start` | password | public | `username`, `credentialRequest`; returns `login`, `credentialResponse`, `expiresAt` for every username; counts as a failure until the finish proves the password |
| `POST /auth/opaque/login/finish` | password | public | `login`, `credentialFinalization`; returns token, expiry, and user (`202` with a challenge while a second step is due); `rekey` while the record uses the previous setup |
| `POST /auth/opaque/register/start` | password | public | `username`, `registrationRequest`; returns `registration`, `registrationResponse`, `expiresAt` |
| `POST /auth/opaque/register/finish` | password | public | `registration`, `displayName`, `setupToken`, `registrationRecord`; `201` with token, expiry, and user |
| `POST /auth/opaque/password/start` | password | user, step-up | `credentialRequest`, `registrationRequest`; returns `change`, `credentialResponse`, `registrationResponse`, `expiresAt` |
| `POST /auth/opaque/password/finish` | password | user, step-up | `change`, `credentialFinalization`, `registrationRecord`; `204`; revokes other sessions |
| `POST /auth/opaque/rekey/start` | password | user, password sign-in, step-up | `rekey`, `registrationRequest`; returns `registration`, `registrationResponse`, `expiresAt`; the session must be the sign-in's or a later one |
| `POST /auth/opaque/rekey/finish` | password | user, step-up | `registration`, `registrationRecord`; `204`; replaces the record only while it is still under the previous setup; sessions stay |
| `POST /auth/opaque/enroll/start` | password | public, rate limited | `enrollment`, `registrationRequest`; returns `registration`, `registrationResponse`, `username`, `expiresAt` |
| `POST /auth/opaque/enroll/finish` | password | public, rate limited | `registration`, `registrationRecord`; `204`; spends the enrollment |
| `POST /admin/users/invite` | password | administrator, step-up | `username`, `displayName`, `role`; `201` with `user`, `enrollment`, `expiresAt` |
| `POST /admin/users/{id}/enroll` | password | administrator, step-up | `200` with `user`, `enrollment`, `expiresAt`; deletes the record and any earlier enrollment, unlocks, revokes sessions |
| `GET /admin/opaque/records` | password | administrator, step-up | `current`, `previous` (absent without a previous setup): OPAQUE records under each setup |
| `GET /auth/sessions` | password, oidc, or email | user | own sessions (current one flagged) |
| `DELETE /auth/sessions/{id}` | password, oidc, or email | user | revoke one; `204` |
| `POST /auth/sessions/revoke-others` | password, oidc, or email | user | `204` |
| `POST /admin/users/{id}/unlock` | password | administrator | clears the lockout; `204` |
| `POST /auth/microsoft/setup` | microsoft | Microsoft user, pending too; rate limited | `setupToken`; the caller becomes the first administrator |
| `POST /auth/oidc/session` | oidc | public; rate limited | `idToken`, `nonce`; returns token, expiry, and user like login |
| `POST /auth/oidc/setup` | oidc | OpenID Connect session, pending too; rate limited | `setupToken`; the caller becomes the first administrator |
| `POST /auth/email/start` | email | public; rate limited | `email`; `202` `{ expiresInSecs }` for every address, then mails a code and a link |
| `POST /auth/email/verify` | email | public; rate limited | `email` and `code`, or `token`; returns token, expiry, and user like login |
| `POST /auth/email/change` | email | user | `email`; `202` `{ expiresInSecs }`, then mails a code to confirm the address |
| `POST /auth/email/confirm` | email | user | `code`; the address becomes the caller's verified email; returns the user |
| `POST /auth/password/forgot` | recovery | public; rate limited | `email`; `202` `{ expiresInSecs }` for every address, then mails a recovery code and link to an account with a password whose verified address it is |
| `POST /auth/password/reset` | recovery | public; rate limited | `email` and `code`, or `token`; revokes every session, clears the lockout, and offers an enrollment (the old password works until it is used); returns `user`, `enrollment`, `expiresAt` for `/auth/opaque/enroll/start` and `/finish` |
| `POST /auth/email/setup` | email | email session, pending too; rate limited | `setupToken`; the caller becomes the first administrator |
| `GET /auth/vault` | vault | user | the vault: `{ kid, epoch, verifier, seal, slots, createdAt, updatedAt }`; `404 VAULT_MISSING` |
| `GET /auth/vault/next` | vault | user | `{ epoch }`: the start epoch of a new vault, above the current and every disabled vault's |
| `POST /auth/vault` | vault | user, recent sign-in | `scheme` (`rsauth/v1`), `kid`, `verifier`, `seal` (for `epoch`), `slots`, `epoch` (1 when absent, above the last disabled vault's); `201` with the vault; `REAUTH_REQUIRED`, `VAULT_EXISTS`, `VAULT_CONFLICT` |
| `PATCH /auth/vault` | vault | user, proof | `epoch`, `proof`, `seal`, `add`, `replace`, `remove`; returns the vault; `PROOF_INVALID`, `VAULT_CONFLICT`, `LAST_SLOT` |
| `POST /auth/vault/rotate` | vault | user, proof | `epoch`, `proof`, new `scheme`, `kid`, `verifier`, `seal`, `slots`; returns the vault under the new key |
| `POST /auth/vault/disable` | vault | user, proof | `epoch`, `proof`; deletes the vault; `204` |
| `POST /auth/vault/slots/{id}/used` | vault | user | sets the slot's `last_used_at`; `204`; no proof |
| `POST /auth/mfa/verify` | mfa | public; rate limited | `challenge`, `code` (authenticator or recovery code); returns token, expiry, and user like login |
| `POST /auth/mfa/step-up` | mfa | user | `code` (or `credential` with keys on); raises the current session to `aal2`; `204` |
| `POST /auth/mfa/totp/begin` | mfa | user, or public with `challenge`; rate limited | `{}` or `{ challenge }`; `{ secret, uri }` |
| `POST /auth/mfa/totp/confirm` | mfa | user, or public with `challenge`; rate limited | `code` (and `challenge`); `204` signed in, or token, expiry, and user with a challenge |
| `DELETE /auth/mfa/totp` | mfa | user, step-up | `code` or `credential`; `204`; `LAST_FACTOR` |
| `POST /auth/mfa/recovery-codes` | mfa | user, step-up | `code` or `credential`; `{ codes }`, replacing earlier ones |
| `DELETE /auth/mfa/recovery-codes` | mfa | user, step-up | `code` or `credential`; `204` |
| `POST /auth/mfa/webauthn/begin` | webauthn | public; rate limited | `challenge`; WebAuthn Level 3 request options, limited to the account's keys |
| `POST /auth/mfa/webauthn/finish` | webauthn | public; rate limited | `challenge`, `credential` (`AuthenticationResponseJSON`); token, expiry, and user like login |
| `POST /auth/mfa/step-up/webauthn/begin` | webauthn | user | request options for a step-up or a fresh factor |
| `POST /auth/mfa/step-up/webauthn/finish` | webauthn | user | `credential`; raises the current session to `aal2`; `204` |
| `POST /auth/mfa/webauthn/register/begin` | webauthn | user, or public with `challenge`; rate limited | `{}` or `{ challenge }`, optional `passkey` (a sign-in passkey: resident key and user verification required; refused with `challenge`); WebAuthn Level 3 creation options |
| `POST /auth/mfa/webauthn/register/finish` | webauthn | user, or public with `challenge`; rate limited | `credential` (`RegistrationResponseJSON`), optional `label` and `passkey` (and `challenge`); `201` with the key signed in, or token, expiry, and user with a challenge |
| `GET /auth/mfa/webauthn` | webauthn | user | the caller's keys (`ListResponse`), each with `signIn` |
| `POST /auth/passkey/begin` | passkey | public; rate limited | `{}`; `token`, `options` (request options without `allowCredentials`, for `mediation: "conditional"`), `expiresAt` |
| `POST /auth/passkey/finish` | passkey | public; rate limited | `token`, `credential` (`AuthenticationResponseJSON`); token, expiry, and user like login, at `aal2`; `401 PASSKEY_REJECTED` |
| `DELETE /admin/users/{id}/mfa` | mfa-reset | administrator, step-up | clears the account's second factors and revokes its sessions; `204`; `403` for the caller's own account |
| `PATCH /auth/mfa/webauthn/{id}` | webauthn | user, step-up | `label`; `204` |
| `DELETE /auth/mfa/webauthn/{id}` | webauthn | user, step-up | `code` or `credential`; `204`; `LAST_FACTOR` |

While `AUTH_MFA` is on, `POST /auth/opaque/login/finish` and `POST /auth/email/verify` answer `202` `{ status, challenge, factors, expiresAt }` for an account that needs a second step (`mfa_required`) or must enroll first (`mfa_enrollment_required`), and `GET /auth/me` carries `mfa` `{ factors, recoveryCodes, required }`.

Bodies use the same envelopes as the RustInit template so applications parse one shape: `{ "data": ... }` for single results (`201` for register and admin create), `{ "items": [...], "total": n }` for lists, an empty `204` for revocations, unlock, and delete. Error bodies: `{ "error": "<message>", "code": "<CODE>", "field": "<name>", "details": {...}, "requestId": "<id>" }`, where `field` names the invalid input on `400`, `details.retryAfterSecs` repeats `Retry-After` on `429` (browsers cannot read that header across origins unless it is exposed), `details.entityName` names what was not found on `404`, and `401` responses carry `WWW-Authenticate: Bearer`. `requestId` comes from the `X-Request-Id` request header when present, in the auth routes, the guard, and the handlers behind the guard (and behind `rsauth::request_scope`); an application middleware that generates ids writes them into that header. Tags are `rsauth.auth` and `rsauth.admin`, so they never merge with an application's own tags. Malformed JSON answers `400 VALIDATION_ERROR` (field `body`), an oversized body `413 PAYLOAD_TOO_LARGE`, and a missing JSON content type `415 UNSUPPORTED_MEDIA_TYPE`.

### Configuration

`AuthConfig::parse(env)` reads these variables (applications may also build the struct directly):

| Variable | Default | Purpose |
| --- | --- | --- |
| `AUTH_METHODS` | `password` | Comma-separated enabled sign-in methods: `password`, `microsoft`, `oidc`, `email`, `passkey` (needs `AUTH_MFA` and `AUTH_MFA_WEBAUTHN`, [ADR-015](../adr/015-passkey-sign-in.md)) |
| `AUTH_OPAQUE_SETUP` | required while `password` is enabled | The OPAQUE server setup: the suite's name, a colon, and the setup in base64url (`opaque-v1:` and 128 bytes: OPRF seed, server private key, fake public key); refused when it names no suite, and at startup when it names another suite than the server runs ([ADR-018](../adr/018-crypto-baseline.md)); from `rsauth::opaque::generate_setup()` or `cargo run -p rsauth --example opaque-setup` (the facade's `opaque` feature, on by default); every record depends on it, so keep it like a signing key |
| `AUTH_OPAQUE_SETUP_PREVIOUS` | empty | The setup before a rotation ([ADR-017](../adr/017-opaque-setup-rotation.md)): answers records made under it until they move; never makes new ones; refused at startup when unreadable, of another suite, equal to `AUTH_OPAQUE_SETUP`, or set while `password` is off |
| `AUTH_MICROSOFT_TENANT_ID` | required for `microsoft` | Directory (tenant) id, a GUID (single tenant only) |
| `AUTH_MICROSOFT_CLIENT_ID` | required for `microsoft` | Application (client) id of the API's registration, a GUID |
| `AUTH_MICROSOFT_CLOUD` | `global` | `global`, `us-government`, or `china`: the sign-in host keys are fetched from |
| `AUTH_MICROSOFT_AUDIENCES` | empty | Extra accepted `aud` values besides the client id and `api://<client-id>` |
| `AUTH_MICROSOFT_CLIENTS` | empty | Application (client) ids allowed to call the API (`azp`); empty allows every app the tenant consented to |
| `AUTH_MICROSOFT_SCOPE` | `access_as_user` | The scope every token must list in `scp` |
| `AUTH_MICROSOFT_NEW_ACCOUNTS` | `pending` | `pending` or `active`: what a first Microsoft sign-in creates |
| `AUTH_OIDC_ISSUER` | required for `oidc` | The provider's issuer URL (`https`, or `http` to the loopback host; no query, fragment, or user info) |
| `AUTH_OIDC_CLIENT_ID` | required for `oidc` | The client id at the provider; ID tokens must name it in `aud` |
| `AUTH_OIDC_NAME` | `OpenID Connect` | The provider's name for sign-in screens |
| `AUTH_OIDC_ALGORITHMS` | `RS256,ES256` | Accepted ID token algorithms among `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `EdDSA` |
| `AUTH_OIDC_CLOCK_SKEW_SECS` | `60` | Allowed clock difference, 0 to 600 |
| `AUTH_OIDC_KEYS_URL` | empty | A `jwks_uri` on another origin than the issuer to trust; the discovery document must name exactly it |
| `AUTH_OIDC_NEW_ACCOUNTS` | `pending` | `pending` or `active`: what a first OpenID Connect sign-in creates |
| `AUTH_OIDC_ISSUER_ALIASES` | empty | Other `iss` values to accept (at most 4, no whitespace or commas); the discovery document must still name `AUTH_OIDC_ISSUER`, and accounts are linked under it |
| `AUTH_OIDC_HOSTED_DOMAINS` | empty | Domain names (at most 32, compared in any letter case) the `hd` claim must name; empty does not read `hd` |
| `AUTH_EMAIL_LINK_URL` | required for `email` | The application's page the link opens; `#token=<token>` is appended as a fragment (`https`, or `http` to the loopback host; no fragment or user info) |
| `AUTH_EMAIL_SECRET` | required for `email` | Server secret that keys the HMAC-SHA256 hashes of codes and link tokens: 32 to 512 bytes, at least 10 distinct characters, no whitespace, no placeholder words (`changeme`, `example`, `secret`, ...); the same on every instance |
| `AUTH_EMAIL_SECRET_PREVIOUS` | empty | The secret before a rotation: verifies challenges issued under it, never keys new ones; same rules, and different from `AUTH_EMAIL_SECRET` |
| `AUTH_PRODUCT_NAME` | empty | Named in the mails' subject and text (it was `AUTH_EMAIL_PRODUCT_NAME`; no alias is kept) |
| `AUTH_PASSWORD_RECOVERY_URL` | empty | Turns on password recovery by email ([ADR-013](../adr/013-smtp-mailer.md)): the application's page the recovery link opens, with the same rules as `AUTH_EMAIL_LINK_URL`; `#token=<token>` is appended as a fragment. Needs `password` and `email` in `AUTH_METHODS`, otherwise it fails at startup |
| `AUTH_EMAIL_NEW_ACCOUNTS` | `off` | `off`, `pending`, or `open`: what an email sign-in of an address without an account does |
| `AUTH_EMAIL_TTL_MINUTES` | `15` | Lifetime of a code and its link, 1 to 60 |
| `AUTH_EMAIL_PER_HOUR` | `5` | Challenges per mailbox (plus-addressed variants together) per hour, and address changes and recoveries per account per hour (each its own budget), 1 to 100 |
| `AUTH_EMAIL_IP_PER_HOUR` | `30` | Starts per client IP per hour |
| `AUTH_VAULT` | `false` | Turns on the end-to-end encryption key vault ([Key Vault](#key-vault)): `VaultService`, the `/auth/vault` routes, and storage access. Off means none of them exist |
| `AUTH_MFA` | `false` | Turns on two-factor authentication ([Two-Factor Authentication](#two-factor-authentication)): `MfaService`, the `/auth/mfa` routes, the second sign-in step, step-up, and storage access. Off means none of them exist |
| `AUTH_MFA_KEY` | required for `AUTH_MFA` | 32 random bytes, base64url (with or without padding): encrypts authenticator secrets and keys recovery code hashes; the same on every instance |
| `AUTH_MFA_KEY_PREVIOUS` | empty | The key before a rotation: still opens secrets and verifies recovery codes; different from `AUTH_MFA_KEY` |
| `AUTH_MFA_ISSUER` | `RsAuth` | The issuer name authenticator apps show: 1 to 64 characters, no `:` or control characters |
| `AUTH_MFA_REQUIRED_ROLES` | empty | Comma-separated roles that must use a second factor (`administrator`, `manager`, `user`) |
| `AUTH_MFA_CHALLENGE_MINUTES` | `5` | Lifetime of a sign-in challenge, 1 to 30 |
| `AUTH_MFA_TOTP_SKEW` | `1` | Time steps accepted either side of now, 0 to 2 |
| `AUTH_MFA_MAX_FAILURES` | `5` | Wrong second factors within the failure window before the second step locks, 3 to 10 |
| `AUTH_MFA_LOCK_MINUTES` | `15` | Length of the first lock, 5 to 1440; each consecutive lock doubles it, up to 1440 |
| `AUTH_MFA_WEBAUTHN` | `false` | With `AUTH_MFA`, turns on security keys and passkeys as a second factor ([ADR-009](../adr/009-security-keys.md)); needs the facade's `webauthn` feature |
| `AUTH_MFA_ADMIN_RESET` | `false` | With `AUTH_MFA`, lets an administrator with step-up clear another account's second factors (`MfaService::reset`, `DELETE /admin/users/{id}/mfa`); revokes that account's sessions and logs `rsauth.mfa.admin-reset` |
| `AUTH_WEBAUTHN_RP_ID` | required for `AUTH_MFA_WEBAUTHN` | The relying party id: a lowercase domain with at least one dot, or `localhost`; not an IP address; changing it makes every key unusable |
| `AUTH_WEBAUTHN_RP_NAME` | `AUTH_MFA_ISSUER` | The name browsers show, 1 to 64 characters |
| `AUTH_WEBAUTHN_ORIGINS` | required for `AUTH_MFA_WEBAUTHN` | Comma-separated origins the browser may answer from (at most 16): `https://` on the relying party id or a subdomain, or `http://localhost` with an optional port; no path and no default port (`:443`, `:80`), which browsers leave out of the origin |
| `AUTH_REGISTRATION` | `off` | Password sign-ups after the first (administrator) account: `off`, `pending` (the account waits for approval), or `open` |
| `AUTH_SETUP_TOKEN` | random, logged once at startup | Token required for the first registration |
| `AUTH_SESSION_TTL_DAYS` | `30` | Sliding session lifetime |
| `AUTH_SESSION_MAX_DAYS` | `90` | Absolute session lifetime |
| `AUTH_TRUSTED_PROXIES` | empty | Comma-separated IPs or CIDRs whose `X-Forwarded-For` is trusted |
| `AUTH_LOCKOUT_THRESHOLD` | `5` | Wrong passwords in a row before the account locks |
| `AUTH_LOCKOUT_MINUTES` | `15` | First lockout length (doubles each time) |
| `AUTH_LOCKOUT_MAX_MINUTES` | `1440` | Longest lockout |
| `AUTH_IP_FAILURE_LIMIT` | `30` | Failed logins per client IP per 15 minutes |
| `AUTH_RATE_LIMIT_PER_MINUTE` | `60` | Requests per client IP per minute to the public auth routes |
| `AUTH_SIGNUP_LINK_URL` | none | Turns on self-signup notifications ([ADR-014](../adr/014-self-signup.md)): the application's decision page the Approve and Reject links open (`#token=...` appended); needs a mailer |
| `AUTH_SIGNUP_NOTIFY` | active administrators with a verified address | Comma-separated addresses that get the approval mail instead, at most 20 |
| `AUTH_SIGNUP_TTL_DAYS` | `7` | How long the approval links work, 1 to 30 |
| `AUTH_SIGNUP_PER_HOUR` | `20` | Approval mails per hour in all; over it requests are stored but not mailed |
| `AUTH_SIGNUP_IP_PER_HOUR` | `3` | Signup requests per client IP per hour |
| `AUTH_RECENT_SIGNIN_MINUTES` | `10` | How recent a sign-in (or, while `AUTH_MFA` is on, a step-up) must be for an address change (`POST /auth/email/change`), to create a vault (`POST /auth/vault`), and for the step-up window of sensitive operations, 1 to 1440 |

Validation: numbers are whole and at least 1; session lifetimes are at most 3650 days and lockout lengths at most one year; `AUTH_SESSION_MAX_DAYS` must be at least `AUTH_SESSION_TTL_DAYS` and `AUTH_LOCKOUT_MAX_MINUTES` at least `AUTH_LOCKOUT_MINUTES`; `AUTH_SETUP_TOKEN` needs 16 or more characters without whitespace; `AUTH_REGISTRATION` is `off`, `pending`, or `open` (any letter case); `AUTH_METHODS` lists at least one known method; the Microsoft ids are GUIDs, and the scope and audiences hold no whitespace or commas; blank values count as unset. The `AUTH_MICROSOFT_*` variables are read only while `microsoft` is enabled, the `AUTH_OIDC_*` variables only while `oidc` is, and the `AUTH_EMAIL_*` variables only while `email` is (`max_attempts`, five wrong codes per challenge, exists only on `EmailConfig::builder`); `max_age` (ten minutes, how old an ID token may be at the exchange) exists only on `OidcConfig::builder`. One `ConfigError` (`rsauth.config.invalid AUTH_...`) names every invalid variable. Two settings exist only on the builder: `failure_window` (15 minutes, the account and per-IP failure window) and `touch_interval` (1 hour). Per-IP limits group IPv6 clients by /64 prefix.

### SMTP Settings

The built-in mailer (the opt-in facade feature `smtp`, [ADR-013](../adr/013-smtp-mailer.md)) has its own configuration. `rsauth::smtp::SmtpConfig::parse(env)` reads these variables and is independent of `AuthConfig::parse`: it returns `Ok(None)` while neither `AUTH_SMTP_URL` nor `AUTH_SMTP_LOG` is set, and one `ConfigError` names every invalid variable. Blank values count as unset.

| Variable | Default | Purpose |
| --- | --- | --- |
| `AUTH_SMTP_URL` | none | The server and credentials: `smtps://user:password@host` (TLS from the first byte, port 465) or `smtp://user:password@host:587?tls=required` (STARTTLS, refused when the server does not offer it); percent-encode reserved characters of the user and password. A URL that sends in the clear fails unless `AUTH_SMTP_ALLOW_PLAIN` is set |
| `AUTH_SMTP_FROM` | required | The sender, `Name <address>` or an address |
| `AUTH_SMTP_REPLY_TO` | none | The reply address |
| `AUTH_SMTP_TIMEOUT_SECONDS` | `10` | Connect and command timeout, 1 to 120 |
| `AUTH_SMTP_CHECK` | `false` | Connect once in `SmtpMailer::start`, so a wrong host or credentials stop the application at startup |
| `AUTH_SMTP_ALLOW_PLAIN` | `false` | Accept a URL without TLS, for a local mail catcher |
| `AUTH_SMTP_LOG` | `false` | **Development only**: log each mail's recipient, purpose, and subject instead of sending it, never its code or link; no `AUTH_SMTP_URL` then |

Booleans are `true`, `false`, `1`, `0`, `yes`, `no`, `on`, or `off`. The URL's credentials are never logged (`Debug` prints the scheme and host only), and send failures log `rsauth.mail.send.failed` with the masked recipient.

## Key Vault

Optional end-to-end encryption ([ADR-007](../adr/007-e2ee-vault.md)); `AUTH_VAULT=true` turns it on (default off).

- **Isolation.** While it is off, `RsAuth::vault()` is `None`, the router has no vault routes, and the vault ports are never called (a sealed-port test keeps it so). Turning it on needs `Ports::vaults` and `Ports::digest` (`build()` fails with `BuildError::VaultUnavailable` otherwise; the facade supplies both with its `postgres` and `crypto` features). The tables exist either way.
- **Keys.** A client makes a 32-byte data key and a 16-byte key id (`kid`), wraps the key into one slot per secret (`passphrase` through Argon2id, `recovery_key`, `security_key` from a WebAuthn PRF output, `password` from the OPAQUE export key) with XChaCha20-Poly1305, and seals the header (`kid`, `epoch`, `verifier`, slots) with an HMAC under the data key. The header names its scheme (`rsauth/v1`, `VaultScheme`): the server refuses others, and the client library refuses a header of a scheme it does not know. Records the application encrypts carry an algorithm id byte in front of the nonce, which the client checks before it decrypts. The server stores the opaque result and never sees a key or a secret.
- **Proof.** Writes after creation carry `proof`, an HKDF output of the data key; the server hashes it with `Digest` and compares it with the stored `verifier` in constant time (`PROOF_INVALID`). A stolen session token cannot remove slots, add its own, rotate, or disable.
- **Epoch.** Every change carries the epoch it read and the server stores `epoch + 1` only while that still holds (`VAULT_CONFLICT`). Clients also remember the highest epoch they saw and refuse an older header (`Keys::current`), since the server cannot be trusted with epochs.
- **Limits.** One to 24 slots; at most one `passphrase`, 10 `recovery_key`, 10 `security_key`, and one `password` slot, one slot per security key credential, and never a `password` slot alone. Removing a slot does not revoke a wrap someone already copied; only rotation does.
- **Client crate.** `rsauth-vault` (facade feature `vault`, `rsauth::vault`) holds everything a client does, on plain types with randomness passed in. The byte formats, seal layout, and trust limits are in the ADR.
- **Security keys.** A `security_key` slot stores its credential's relying party id (`rpId`, required and sealed). The server verifies no WebAuthn ceremony for the vault: `rsauth_vault::prf` builds the creation and request options (PRF salt per slot, user verification required), reads the PRF output, and extends the second factor's options so one touch signs in and unlocks, dropping any PRF input the server set ([ADR-012](../adr/012-vault-security-keys.md)). The client refuses a header whose slots carry optional fields of another kind (`Seal`). WebAuthn finish bodies that carry PRF results answer `VALIDATION_ERROR` (`check_prf`), so a client that leaks the output fails in development.
- **Password slots** ([ADR-016](../adr/016-vault-password-slots.md)). The key is HKDF-SHA256 of the OPAQUE export key with the slot's `salt` (info `rsauth/vault/kek/password/v1`); only the client derives it. Against a server compromise (the database and `AUTH_OPAQUE_SETUP`, or the previous setup during a rotation) a password slot is only as strong as the sign-in password: offline guessing then costs one Argon2id run per guess. The kind exists only while password sign-in is enabled too (`VALIDATION_ERROR` on `kind` otherwise; the vault service holds `Ports::opaque_records` and the suite and server key of `Ports::opaque` only then, and a sealed-port test keeps the OPAQUE ports untouched otherwise). The server binds each new wrap to the SHA-256 (`Digest`) of the account's record credential identifier (`OpaqueRepository::identifier`, a record of another suite or `AUTH_OPAQUE_SETUP` counting as none) and answers `stale: true` on every read once the record changed (a change without the rewrap, an enrollment, a recovery reset), the account has none, or password sign-in is off. After a change the client rewraps the slot in one `PATCH`; the unwrap fails with `VaultError::StalePassword` for a stale slot.
- Logs: `rsauth.vault.created`, `rsauth.vault.changed`, `rsauth.vault.rotated`, `rsauth.vault.disabled`, `rsauth.vault.reauth-required`, `rsauth.vault.proof-invalid`; infrastructure keys `rsauth.vault.ports-missing`, `rsauth.vault.epoch-overflow`, `rsauth.vault.kind-unknown`, and `rsauth.vaults.*` in storage. Proofs, wraps, and keys are never logged.

## OPAQUE Password Authentication

The only password protocol: password sign-in (`password` in `AUTH_METHODS`) always runs it ([ADR-011](../adr/011-opaque-password-authentication.md)). The suite: OPAQUE-3DH (RFC 9807) on opaque-ke 4 with ristretto255, SHA-512, and client-side Argon2id (`t = 3`, `m = 64 MiB`, `p = 4`, zero salt), default identifiers, no context, base64url on the wire: the defaults of `@serenity-kit/opaque`.

- **Isolation.** While `password` is off, `RsAuth::opaque()` is `None`, no OPAQUE route is mounted, and the OPAQUE ports are never called (a sealed-port test keeps it so). While it is on, the server needs `AUTH_OPAQUE_SETUP`, `Ports::opaque_records`, and `Ports::opaque` (`build()` fails with `BuildError::OpaqueUnavailable` otherwise; the facade supplies both ports with its `postgres` and `opaque` features). There is no classic sign-in, registration, change, or administrator-set password: administrators invite and enroll (see Changes), and unlock. The tables exist either way.
- **States.** Each start stores the server's state under the hash of a random 256-bit token with its purpose, account or username, the IP slot it reserved, and a 60-second expiry; its finish takes it once. `purge` deletes expired states and enrollments. A change is bound to the caller's account.
- **Brute force.** A sign-in start reserves a failure for the account (or unknown username) and the client IP with the shared `LoginGuard` before answering, since the client can test a guess against the answer offline; a finish that proves the password gives both back, exactly the IP slot and window its start reserved. A change start checks first that the caller has an OPAQUE record (`VALIDATION_ERROR` on `current` otherwise, nothing counted). The start that fills the window locks the account at once and only its own correct finish lifts the lock, so abandoned starts lock like wrong passwords. The counters are those of [Brute-Force Protection](#brute-force-protection).
- **Unknown usernames.** Usernames without an account, accounts without a record, and records of another suite or of a setup the server no longer has get opaque-ke's fake record of the current setup: the setup's fake public key, a masking key random per call, and an OPRF key derived from the seed, a fixed prefix, and the canonical username. Only the OPRF key is stable across starts (as for a real record, whose masked answer also differs per call); the size and cost match, and no password opens it.
- **Credential identifiers.** Each record gets a fresh random identifier from which the OPRF key derives, so the registration start is no oracle for an existing account's key and nothing can be computed for a record before it exists.
- **Outcome.** A proven password gives a `SignIn`: a session with method `password`, or the second step while `AUTH_MFA` is on. The second factor's reuse window and the superseded-sign-in check read the record's `changed_at`, and the finish checks that the record's identifier is unchanged since the start before it opens a second step.
- **Changes.** A change proves the current password and registers the new one in one exchange, then revokes the caller's other sessions and challenges (step-up while `AUTH_MFA` is on and the account has a factor). Every credential write locks the `auth.users` row and runs in one transaction. Administrators `invite` (an account without a credential) and `enroll` (a reset: record and old enrollment deleted, account unlocked, sessions and challenges revoked); both return a single-use 256-bit enrollment token, stored hashed, valid `AUTH_OPAQUE_ENROLL_HOURS`, which the person spends at `enroll/start` and `enroll/finish`.
- **Setup rotation** ([ADR-017](../adr/017-opaque-setup-rotation.md)). With `AUTH_OPAQUE_SETUP_PREVIOUS` set, a record under the previous setup's public key gets that setup's answer, so the answer of a start still tells nothing about the record or its setup. Its proven sign-in carries a `rekey` token: a `rekey-grant` state for the account with the proved record's credential identifier, created at the start's time and valid `AUTH_RECENT_SIGNIN_MINUTES` (stored before the answer; if that fails, the new session is withdrawn). `rekey_start` takes it from a `password` session of the same account created at or after that time, checks that the record is still the proved one under the previous setup, and answers a registration under the current setup with a `rekey` state; `rekey_finish` takes only that `rekey` state (never a grant), checks the session again, replaces the record only while it is still the proved one under the previous key (`OpaqueRepository::rekey`), keeps the sessions, and logs `rsauth.password.rekeyed`. Only a proven password registers a new one, as for a change. A change of such a record proves it under the previous setup and stores the new one under the current setup. `AdminService::opaque_records` counts the records under each setup. The export key changes with the setup, so the client rewraps a vault password slot in the same step.
- **Clients.** Browsers use `@serenity-kit/opaque` with its defaults; Rust clients use `rsauth::opaque::{Registration, Login}`. The client checks the password policy, since the server never sees the password. The export key stays with the client (it can unlock a vault password slot, see [Key Vault](#key-vault)).
- Logs: `rsauth.login.succeeded` (with `protocol = "opaque"`), `rsauth.login.failed`, `rsauth.user.registered`, `rsauth.password.changed`, `rsauth.password.enrolled`, `rsauth.admin.password-reset`, `rsauth.login.superseded`, `rsauth.opaque.setup-changed`, `rsauth.opaque.suite-unknown`, `rsauth.opaque.rekey-offered`, `rsauth.password.rekeyed`; infrastructure keys (`rsauth.opaque.setup-invalid`, `rsauth.opaque.setup-repeated`, and `rsauth.opaque.suite-mismatch` at startup) `rsauth.opaque.*` and `rsauth.opaque-credentials.*`, `rsauth.opaque-states.*`, `rsauth.opaque-enrollments.*` in storage. Passwords, OPAQUE messages, states, records, enrollment tokens, and export keys are never logged.

## Two-Factor Authentication

Optional second factor for password and email sign-in ([ADR-008](../adr/008-two-factor-authentication.md)); `AUTH_MFA=true` turns it on (default off).

- **Isolation.** While it is off, `RsAuth::mfa()` is `None`, the router has no MFA routes, `GET /auth/me` has no `mfa` field, the sign-in calls answer as before, and the MFA ports are never called (a sealed-port test keeps it so). Turning it on needs `Ports::mfa` and `Ports::mfa_crypto` (`build()` fails with `BuildError::MfaUnavailable` otherwise; the facade supplies both with its `postgres` and `crypto` features) and `AUTH_MFA_KEY`.
- **Factors.** An authenticator app (TOTP, RFC 6238: HMAC-SHA1, 6 digits, 30 seconds, `AUTH_MFA_TOTP_SKEW` steps either side, a step at or below `last_step` refused in one atomic statement) with its 20-byte secret encrypted under `AUTH_MFA_KEY`, and 10 single-use recovery codes (10 Crockford base32 characters, `ABCDE-FGHJK`, read leniently; HMAC-SHA256 under a key derived from `AUTH_MFA_KEY`) that work only while the authenticator exists.
- **Sign-in states.** After a correct password or email code, an account with a confirmed factor gets `MfaRequired` (a 256-bit challenge token, stored hashed, single use, `AUTH_MFA_CHALLENGE_MINUTES`) and no session; one whose role is in `AUTH_MFA_REQUIRED_ROLES` with nothing enrolled gets `EnrollmentRequired` (a challenge that only allows authenticator enrollment, then the session). The second step answers a session with `methods` `{password, totp}` (or `recovery_code`) and `aal2`. Microsoft and OpenID Connect sign-in are not affected.
- **Lockout.** `AUTH_MFA_MAX_FAILURES` wrong factors within the failure window lock the second step for `AUTH_MFA_LOCK_MINUTES` (`429 MFA_LOCKED`), doubled per consecutive lock up to a day until a correct factor, counted per account in `auth.mfa_failures` with the atomic reservation of the password lockout; failures also count per client IP. An authenticator secret of an unknown format version, sealed with neither configured key, or that does not open is an internal error (`rsauth.mfa.secret-version-unknown`, `rsauth.mfa.secret-key-unknown`, `rsauth.mfa.secret-unreadable`) that counts as no failure.
- **Step-up.** While an account has a factor, changing the password, starting an address change, every MFA change, administrator writes, and vault create, change, rotate, and disable need an `aal2` session that signed in or stepped up within `AUTH_RECENT_SIGNIN_MINUTES` (`401 STEP_UP_REQUIRED`). An account of a role in `AUTH_MFA_REQUIRED_ROLES` without a factor gets `401 MFA_ENROLLMENT_REQUIRED` for them until it enrolls (enrollment itself stays open). Administrator reads need a session that meets the sign-in policy: `aal2` of any age while the administrator has a factor (`STEP_UP_REQUIRED`), and enrollment first for a required role without one (`MFA_ENROLLMENT_REQUIRED`). `MfaService::step_up` raises the current session. MFA changes also need a fresh code in the request.
- **Enrollment.** Starting an authenticator while signed in (`MfaService::begin`, `POST /auth/mfa/totp/begin`) needs a sign-in or step-up within `AUTH_RECENT_SIGNIN_MINUTES` (`401 REAUTH_REQUIRED`, logged as `rsauth.mfa.reauth-required`), so a stolen older session cannot enroll its own authenticator. Unconfirmed authenticators expire after a day.
- **Changes.** Confirming or removing an authenticator revokes the account's other sessions; removing it deletes the recovery codes and is refused (`LAST_FACTOR`) while the role requires MFA. A password change or reset, an administrator's change, and signing out the other sessions also delete the account's open challenges. An enrollment challenge confirms its authenticator and is consumed in one transaction, after the sign-in checks. No administrator reset yet; the trade-offs are listed in ADR-008.
- **Security keys** ([ADR-009](../adr/009-security-keys.md)). With `AUTH_MFA_WEBAUTHN=true`, security keys and passkeys are a primary factor (`webauthn`, up to 10 per account) beside the authenticator app: the second sign-in step, step-up, and the fresh factor of changes take an assertion instead of a code, failed assertions count toward the lockout, and recovery codes stay valid while any primary factor exists. `rsauth-webauthn` checks the challenge, the origin, the relying party id hash, user presence (user verification is preferred, logged, not required), and the signature; the core keeps single-use ceremonies bound to the account, purpose, and challenge or session, the account's own keys, the user handle, and the signature counter (refused when the stored counter is nonzero and the new one is not higher, a drop to 0 included, `rsauth.mfa.webauthn.counter`). Registering or removing a key revokes the other sessions and challenges; removing needs a step-up and a fresh factor. While it is off, no key route or port runs, and stored keys still count as factors (fail closed).
- **Passkey sign-in** ([ADR-015](../adr/015-passkey-sign-in.md)). With `passkey` in `AUTH_METHODS`, a key registered with `passkey` (a discoverable credential that verifies the user, flagged `sign_in`; user verification is checked from signed flags, while "resident key required" rests on the browser's unsigned `credProps.rk`, and a missing report passes) signs in on its own and without a username: `begin` and `finish` give a session with `methods` `{passkey}` at `aal2`, which never needs a second step and counts as covered by two-factor authentication. Its user handle is HMAC-SHA256 of the account id under a key derived from `AUTH_MFA_KEY`, never the account id or username. Every failure answers `401 PASSKEY_REJECTED`, counts per client IP, and is logged `rsauth.passkey.rejected` with a reason; a bad signature or an unknown credential counts per IP only, so a stranger who knows a credential id cannot lock the account. Only an assertion whose signature verifies but that breaks a rule (user verification, user handle, counter, backup eligibility) also counts toward the second-step lockout, and that lockout never refuses an assertion that passes. A session stored after the key was removed (an administrator's reset) is withdrawn. A sign-in passkey is also a second factor for password sign-in. The server adds no PRF extension and refuses PRF results, as for every assertion.
- **Administrator reset.** With `AUTH_MFA_ADMIN_RESET=true`, `MfaService::reset(actor, id)` lets an active administrator with step-up clear another account's authenticator, keys, recovery codes, open challenges, and failure counts in one transaction, then revokes its sessions; logged `rsauth.mfa.admin-reset` at warning level with the actor, the account, and counts. Vault slots stay.
- Logs: `rsauth.mfa.challenge-issued`, `rsauth.mfa.verified`, `rsauth.mfa.enrolled`, `rsauth.mfa.removed`, `rsauth.mfa.stepped-up`, `rsauth.mfa.recovery-generated`, `rsauth.mfa.recovery-cleared`, `rsauth.mfa.recovery-used`, `rsauth.mfa.code-rejected`, `rsauth.mfa.locked`, `rsauth.mfa.step-up-required`, `rsauth.mfa.enrollment-required`, `rsauth.mfa.reauth-required`, `rsauth.mfa.challenges-revoked`, `rsauth.mfa.webauthn.attested`, `rsauth.mfa.webauthn.asserted`, `rsauth.mfa.webauthn.rejected`, `rsauth.mfa.webauthn.counter`; infrastructure keys `rsauth.mfa.ports-missing`, `rsauth.mfa.secret-version-unknown`, `rsauth.mfa.secret-key-unknown`, `rsauth.mfa.secret-unreadable`, and `rsauth.mfa.*` in storage. Secrets, codes, and challenge tokens are never logged.

## Contracts

`rsauth-contracts` holds the request and response DTOs (camelCase JSON, RFC 3339 timestamps, UUID ids) with `utoipa::ToSchema`, the template's `DetailsResponse<T>` and `ListResponse<T>` envelopes, and `ErrorResponse`. OpenAPI schema names carry a `rsauth.` prefix. Types that hold a password or token print `***` in `Debug`. Under the `ts` feature they derive `ts_rs::TS` so applications can export them into their own generated TypeScript; the facade re-exports them as `rsauth::contracts::*`. It depends on `rsauth-core` for one purpose: the conversions between the core's WebAuthn types and their JSON (`WebAuthnCreationOptions::from(&options)`, `Attestation::try_from(&credential)`, ...), so the axum routes and applications on other frameworks send the same options and run the same shape checks. The repository also ships `packages/contracts` (`@rsauth/contracts`): the generated types plus Zod schemas that `satisfies` them, the envelope helpers, route paths, error codes, and small helpers (`hasRole`, `retryAfterSecs`, `isMfaChallenge`), for web apps that install it from git (`github:host39/rsauth#<ref>&path:packages/contracts`). It ships TypeScript sources that the application's bundler compiles, with `zod` 4 as a peer dependency. Request schemas repeat the server's input rules and messages; response schemas accept a newer server within the same major version (unknown fields are dropped, an unknown role reads as `user`). [The integration guide](../integration.md) covers both the Rust and the web side.

## Security Notes

The cryptography baseline ([ADR-018](../adr/018-crypto-baseline.md)) lists every primitive, its key size, and its quantum exposure, and sets the rules new code follows: every stored format carries a scheme or algorithm id, symmetric first (256-bit keys, XChaCha20-Poly1305, HKDF-SHA256, Argon2id, HMAC-SHA256), public-key cryptography only where unavoidable, hybrid post-quantum during the transition, audited libraries only, and a hybrid option for everything quantum-vulnerable the library controls before 2030 (NIST IR 8547).

- No password reaches the server and no password hash is stored: password sign-in is OPAQUE only, with Argon2id key stretching on the client (see [OPAQUE Password Authentication](#opaque-password-authentication)).
- Tokens: 256 bits from the OS RNG; only the SHA-256 is stored; lookups are by hash.
- Secrets the core compares itself (token and code hashes, vault proofs, authenticator codes, passkey user handles) go through one constant-time helper on `subtle` (`rsauth_core::values::same`), never `==`; lookups by hash in storage need none, since a hash reveals nothing about its input.
- Every admin change to a user and every password change revokes that user's sessions (password change keeps the current session). A sign-in that verified a password which was changed or reset while it ran re-reads the credential after storing its session and withdraws it (`rsauth.login.superseded`, answered `INVALID_CREDENTIALS`), so no session made with a replaced password survives the revocation.
- Logs use dotted keys (`rsauth.login.failed`, `rsauth.setup.token-issued`) and never include passwords, tokens, or hashes.
- No `unsafe`; Clippy denies `print_*` and `dbg!`.
- Microsoft sign-in: RS256 only with keys from the tenant's key set (2048 to 8192-bit), fetched only from the configured cloud's sign-in host over TLS (platform roots, `HTTPS_PROXY` honoured, no redirects, at most 256 KiB); every claim check in [Sign-In Methods](#sign-in-methods); accounts selected by tenant and object id only; tokens never logged.
- Outbound TLS (the Microsoft and OpenID Connect fetches): rustls on its aws-lc-rs provider with `prefer-post-quantum`, so the client offers the hybrid group `X25519MLKEM768` first (its key share in the first hello) and falls back to `X25519`, `P-256`, or `P-384` for servers without it; a recorded session cannot be decrypted later by a quantum computer when the server supports the hybrid group. The provider goes into each client configuration explicitly and is never installed process-wide. Inbound TLS is the reverse proxy's job; the integration guide asks for `X25519MLKEM768` there too. Token and authenticator signatures (RSA, ECDSA, Ed25519 on ring) are checked live, so they cannot be harvested for later; post-quantum signature algorithms follow once providers and authenticators ship them ([ADR-010](../adr/010-post-quantum-tls.md)).
- OpenID Connect sign-in: the algorithm allow list never holds `none` or an HMAC algorithm; keys fetched from the issuer's origin only (or the pinned `AUTH_OIDC_KEYS_URL`) after an exact issuer match in the discovery document, with the Microsoft fetch limits; ID tokens are accepted once across every instance (recorded by hash in `auth.oidc_exchanges` for `max_age` plus twice the clock skew, atomically before the session is created), within ten minutes of `iat`, and only with the nonce the client sent; accounts selected by issuer and subject only; tokens and nonces never logged.
- Password recovery ([ADR-013](../adr/013-smtp-mailer.md)): `POST /auth/password/forgot` answers `202` the same for every address; challenges, limits, and keyed hashes are email sign-in's (purpose `recover`, bound to the account); a redeemed challenge deletes the old password, revokes every session, clears the lockout, and ends second-step challenges, and the new password is registered with OPAQUE, so the server never sees it; failed redemptions count against the client IP; second factors stay. A reset cannot recover a vault.
- Email sign-in: codes of 40 bits and link tokens of 256 bits, stored as HMAC-SHA256 hashes keyed by a server secret that is not in the database (so a database copy alone does not reveal codes) and compared in constant time; five wrong codes, one redemption, and 15 minutes per challenge; per-mailbox, per-account (address changes), and per-IP sending limits; address changes only within a recent sign-in; the same answer and timing for every address at `start` and the same error for every failed redemption; links redeemed only by `POST`; codes, tokens, links, and full addresses never logged. Whoever controls a mailbox controls the accounts verified with it.
- A disabled sign-in method's code never runs: no service, no routes, no token parsing, and its sessions do not verify.
- OPAQUE: the server never receives the password; records cannot be opened without the password and `AUTH_OPAQUE_SETUP`, and allow no precomputation (random credential identifiers); single-use 60-second states under token hashes; failures counted at the start; unknown usernames answered with fake records; a password change needs the current password, so a stolen session cannot set one; a rekey needs the token of a sign-in that proved the password, bound to that sign-in's account and session, and a previous setup kept during a rotation keeps the records under it open to an offline attack by a holder of it and the record table until they move.
- Two-factor authentication: authenticator secrets encrypted with XChaCha20-Poly1305 under a key outside the database (bound to the account id), with a format version and key id in front; recovery codes and challenge tokens stored only as hashes; authenticator codes compared in constant time (every step of the window computed and compared, `rsauth_core::values::same`); replayed time steps refused atomically; second-step lockout per account and failures per client IP; challenges single use and short-lived; secrets, codes, and tokens never logged. Security keys: origins and the relying party id checked on every answer, single-use server-side ceremonies, credential ids unique across accounts, signature counters compared and stored atomically, attestation not trusted, and credentials, challenges, and signatures never logged.

## Testing

- Core: unit tests with in-memory fakes (behind a `testing` feature) for every service rule: setup token, first-admin, closed registration, throttling windows, sliding and absolute expiry, disabled users, last-administrator guard, session revocation on changes, pending accounts and approval, and method isolation (the ports of a disabled method are sealed: any call fails the test), and every two-factor rule (replayed steps, skew edges, parallel use of one code, lockout and unlock, last factor, recovery codes, challenge expiry and single use, enrollment-required sign-in, step-up, session revocation, and MFA off), and every security key rule (single-use ceremonies, keys of other accounts, forged signatures, user handles, counter regressions, the key limit, duplicate credentials, the enrollment race, and keys off with sealed ports). The fakes include `FakeKeys` for WebAuthn and `FakeOpaque`, a transparent stand-in for OPAQUE, for every OPAQUE rule (unknown usernames, failures at the start, the lock of abandoned starts, single-use and expiring states, the second factor, changes, enrollments, recovery offers, and password sign-in off sealing the OPAQUE ports). The fakes include `FakeVerifier` for Microsoft tokens and OpenID Connect ID tokens (`Fakes::oidc`).
- Microsoft: the verifier against tokens signed with a test key (every claim rule, the pinned algorithm, tampering), the key cache with paused time (refresh, cooldown, single fetch, stale keys), and an ignored live test of the key fetch.
- OpenID Connect: the verifier against a local hyper provider (discovery and key set) with RSA and P-256 test keys: every claim rule, `alg` `none`, HMAC with the public key as secret, pinned algorithms, foreign `jwks_uri`, issuer mismatch, an unknown `kid` refetching once, and oversized documents.
- WebAuthn: the verifier against a software authenticator (ring keys, a CBOR and DER writer): `none` and `packed` attestation with ES256 and EdDSA, and a refusal for every check (challenge, origin, cross-origin frame, relying party id hash, presence, verification, signature, malformed CBOR).
- OPAQUE: `rsauth-opaque`'s client against its server (wrong passwords, other identifiers and setups, fake records of equal size, malformed messages) and a record made by `@serenity-kit/opaque` in Node.js that the Rust client must open; the facade runs the real client and server through the service and over HTTP on Postgres.
- Postgres: `#[sqlx::test]` tests (ignored unless Postgres is available, `make test-db`) for the repositories, including two concurrent first registrations where exactly one becomes administrator.
- Axum: route tests with `tower::ServiceExt::oneshot` against an in-memory service stack, and end-to-end tests against Postgres through the facade.
- Applications: the facade's `testing` feature re-exports the in-memory fakes, so `RsAuth::builder().ports(Fakes::new().ports())` builds the real router and guard without a database.
- CI: a slim lint job (`ubuntu-slim`), a Rust plus Postgres job (`ubuntu-latest`).

## Upgrades and Compatibility

Until the first release after `1.0.0`, RSAuth keeps **no backward compatibility**: old protocols, formats, deprecated APIs, migration shims, and upgrade guarantees are removed instead of carried, and new ones are not added. Each release's changelog says what an application must change. The upgrade policy of [ADR-002](../adr/002-lockout-and-upgrades.md) (expand then contract, deprecation periods, rollbacks across releases, upgrade testing in CI) is deferred until then.

### Versions and Releases

- Semantic version tags `vMAJOR.MINOR.PATCH`. Before 1.0, any release may break; every break is listed in [`CHANGELOG.md`](../../CHANGELOG.md) under "Upgrade Notes" with the exact steps.
- Applications pin a tag: `rsauth = { git = "https://github.com/host39/rsauth", tag = "<release>" }` (a `rev` until a release tag is on GitHub; versions stay `0.1.0` until the owner names the next one). The npm package `@rsauth/contracts` carries the same version.
- The facade crate `rsauth` is the only supported Rust surface. The inner crates may change in any release.

### Schema Ownership

- The library owns the whole `auth` schema. Applications never write to `auth` tables and never read them directly; they use the library's services and HTTP routes.
- The one stable database contract is `auth.users (id uuid primary key)`, so application tables can declare `REFERENCES auth.users (id) ON DELETE CASCADE`. No release renames, retypes, or drops it.

### Migrations

- Embedded in the crate and tracked in `auth._sqlx_migrations`, separate from the application's own history. Applications call `rsauth::migrate(&pool)` first, then their own migrations, in their single migrate step. Upgrading the library and running that step applies the new auth migrations automatically.
- Before 1.0 the history may be squashed into one baseline (it was, into `20261126170000_baseline`); a database that applied the old history then fails to migrate and must recreate the `auth` schema. After 1.0, a released migration file never changes (sqlx checksums it).
- Readers are lenient with stored values: an unknown sign-in method is skipped, an unknown assurance level reads as `aal1`, an unknown role as `user` (the least privilege), and stored usernames and display names are not re-validated. Updates write only the fields they change, so a value read leniently is never overwritten with that reading.
- **Schema check at startup.** `RsAuth::build()` compares the applied `auth` migrations with the embedded ones (`rsauth::schema_status`). Pending migrations fail it with "Auth schema is out of date: run migrations"; applied migrations the library does not know (the database is newer than the code) with "Auth schema is newer than this version of rsauth"; an applied migration whose checksum differs from the embedded file with "Auth schema does not match this version of rsauth". `rsauth::migrate` itself fails on unknown applied migrations too.

### Rust API

- Public enums that may grow (`AuthError`, `Role`, `AuthMethod`, `Assurance`) are `#[non_exhaustive]`; applications keep a wildcard arm.
- Configuration and inputs use builders or constructors, never public struct literals, so new options are additive.
- Dependency ranges (`axum`, `sqlx`, `utoipa`) match the RustInit template; bumping a major of one of them is called out in the changelog.
- A compatibility test keeps the documented integration example compiling against the facade.

### HTTP API and Contracts

- Error codes are stable strings; new codes may appear, so clients handle unknown codes generically.
- Before 1.0, routes and fields may change or go in any release; the changelog lists them.

### Consumer Checklist (Applications)

1. Keep all rsauth usage in one adapter module of the application, which maps `AuthError` into the application's error type and `AuthUser` into the application's own actor type. An upgrade then touches one module.
2. Run `rsauth::migrate` before the application's migrations in the same migrate step and in CI.
3. Upgrade by bumping the tag, reading the changelog's upgrade notes, running the migrate step, and running the full test suite.
