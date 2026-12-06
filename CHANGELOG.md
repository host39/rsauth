# Changelog

All notable changes to RsAuth are recorded here. The format follows [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/), and releases follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html) with tags `vMAJOR.MINOR.PATCH`. The `rsauth` crate and the npm package `@rsauth/contracts` share one version.

The owner decides every version: before `1.0.0` it changes only when the owner asks (a breaking change alone does not bump it), and from `1.0.0` on it follows semver. Before `1.0`, a minor release may break. Every release lists its breaking changes, its schema changes, and whether it may be skipped under "Upgrade Notes", with the exact steps. The compatibility rules behind them are in [Upgrades and Compatibility](./docs/design/rsauth.md#upgrades-and-compatibility).

## [Unreleased]

The library is renamed to RsAuth (repository `host39/rsauth`, formerly `host39/lib-rustauth`) and is now functions first: the services and request helpers work on any framework, and the axum adapter is opt-in. The reasons are in [ADR-004](./docs/adr/004-functions-first.md).

Sign-in methods chosen at startup, and Microsoft Entra ID sign-in. Design: [ADR-003](./docs/adr/003-sign-in-methods.md).

OpenID Connect sign-in with any standards-compliant provider (Authelia and others), configured by issuer URL. Design: [ADR-005](./docs/adr/005-openid-connect.md).

Passwordless email sign-in with a one-time code and a magic link from one mailed challenge. Design: [ADR-006](./docs/adr/006-email-sign-in.md).

Optional end-to-end encryption key vault: clients wrap a data key they made into slots, the server stores only opaque wraps, and applications encrypt their own records. Design: [ADR-007](./docs/adr/007-e2ee-vault.md).

### Added

- `AUTH_METHODS` (default `password`): the sign-in methods a server accepts, `password`, `microsoft`, or both. A method that is off gets no service, no routes, and no token checks: its routes answer like unknown paths, and its kind of bearer token is refused before it is read (so while password sign-in is off, no session verifies). `AuthConfig::methods`, `AuthConfig::enabled`, and `AuthConfigBuilder::methods`.
- Microsoft sign-in: the Entra ID v2.0 access token a web app gets with MSAL is checked on every request (RS256 with the tenant's published keys; `iss`, `tid`, `aud`, `azp`, `scp`, `exp`, `nbf`, `oid`). Settings: `AUTH_MICROSOFT_TENANT_ID`, `AUTH_MICROSOFT_CLIENT_ID`, `AUTH_MICROSOFT_CLOUD`, `AUTH_MICROSOFT_AUDIENCES`, `AUTH_MICROSOFT_CLIENTS` (allowed client apps), `AUTH_MICROSOFT_SCOPE`, `AUTH_MICROSOFT_NEW_ACCOUNTS` (`MicrosoftConfig::builder`, `AuthConfigBuilder::microsoft`). The new crate `rsauth-microsoft` fetches the keys over HTTPS (hyper and rustls on ring, `HTTPS_PROXY` honoured) from the cloud's sign-in host; the facade feature `microsoft` (on by default) holds it, and `rsauth::microsoft` exposes `MicrosoftVerifier`, `HttpsKeys`, and `KeySource`.
- Pending accounts: the first Microsoft sign-in of a person creates an account (role `user`) linked to their tenant and object id, waiting for approval unless `AUTH_MICROSOFT_NEW_ACCOUNTS=active`. The guard answers pending accounts `403 ACCOUNT_PENDING`, except on `GET /auth/me`, `POST /auth/logout`, and routes behind the new `guard().admit_pending()`; `guard().optional()` treats them, and disabled Microsoft accounts, as anonymous. `AuthService::identify` returns pending callers for code that decides itself. `User::pending_since`, `User::is_pending`, `Principal::pending`, `AuthService::approve` (for the application's own decision), `AdminService::approve`, and `POST /admin/users/{id}/approve`.
- `POST /auth/microsoft/setup`: first-run setup with Microsoft sign-in; with the setup token, the caller becomes the first administrator.
- One service per sign-in method: `PasswordService` and `MicrosoftService`, reached through `RsAuth::password()`, `RsAuth::microsoft()`, `AuthService::password()`, and `AuthService::microsoft()` (each `None` while the method is off).
- `RsAuthBuilder::microsoft_keys` (fetch the tenant's keys with the application's own client) and, with the `testing` feature, `RsAuthBuilder::microsoft_verifier` (tests against a real database).
- Ports for Microsoft sign-in: `IdentityVerifier`, `IdentityRepository` (`Ports::identities`, `Ports::microsoft`), `Identity`, `IdentityKey`, `Provider`, and `UserRepository::administrators`. The `testing` feature adds `FakeVerifier` and `FAKE_TENANT`.
- `AuthMethod::Microsoft`; error codes `ACCOUNT_PENDING` and `METHOD_DISABLED` (`AuthError::AccountPending`, `AuthError::MethodDisabled`); `BuildError::MethodUnavailable`.
- Contracts: `SetupStatusResponse.methods` (`SignInMethod`), `UserResponse.pending`, and `MicrosoftSetupRequest`. `@rsauth/contracts` adds `SIGN_IN_METHODS`, `signInMethodSchema`, `microsoftSetupRequestSchema`, `authRoutes.approveUser`, and `authRoutes.microsoftSetup`; its schemas read an older server's setup status as password only and its users as approved.
- Storage: `auth.identities` and `auth.users.pending_since` (migration `20261130120000_create_identities`).
- Logs: `rsauth.microsoft.account-created`, `rsauth.microsoft.token-rejected` (debug, with a reason, never the token), `rsauth.microsoft.keys.fetched`, `rsauth.microsoft.keys.fetch-failed`, `rsauth.setup.claimed`, `rsauth.user.approved`, `rsauth.admin.user-approved`.
- `rsauth::bearer(authorization)` reads the token of an `Authorization` header value, and `rsauth::client_ip(peer, forwarded_for, trusted_proxies)` resolves the client address behind trusted proxies. Both take plain strings and addresses, so applications on any framework (or none) read requests the way the axum adapter does, which now uses them too.
- `AuthError::status()` gives the HTTP status code as a number, and `AuthError::public_message()` the message safe to show clients (`AuthError::INTERNAL_MESSAGE` for server errors, whose key and source belong in the log).
- The README and the integration guide lead with using the services without a framework.
- OpenID Connect sign-in, the method `oidc`: the web app runs the authorization code flow with PKCE at the provider and exchanges the ID token once for an RsAuth session at `POST /auth/oidc/session` (`{ idToken, nonce }`, answered like `POST /auth/login`), or calls `OidcService::sign_in(id_token, nonce, client)`. The ID token is checked against the provider's published keys (algorithm from an allow list that never holds `none` or `HS*`, `kid`, then `iss`, `aud`, `azp`, `exp`, `nbf`, `iat` no older than ten minutes, `sub`, and the nonce). Each ID token is exchanged once across every server instance (a replay answers `401`; the record is the table `auth.oidc_exchanges`, written atomically before the session is created and released when the exchange fails), and only for an identity of the configured issuer, also with a custom verifier. Settings: `AUTH_OIDC_ISSUER`, `AUTH_OIDC_CLIENT_ID`, `AUTH_OIDC_NAME`, `AUTH_OIDC_ALGORITHMS` (default `RS256,ES256`), `AUTH_OIDC_CLOCK_SKEW_SECS` (default 60), `AUTH_OIDC_KEYS_URL` (only for keys on another origin than the issuer), and `AUTH_OIDC_NEW_ACCOUNTS` (`OidcConfig::builder`, `AuthConfigBuilder::oidc`, `AuthConfig::oidc`). The new crate `rsauth-oidc` reads the provider's discovery document and keys over HTTPS (hyper and rustls on ring, `HTTPS_PROXY` honoured); the opt-in facade feature `oidc` holds it, and `rsauth::oidc` exposes `OidcVerifier`, `HttpsDocuments`, and `DocumentSource`.
- OpenID Connect accounts are linked by issuer and `sub` in `auth.identities`; the first sign-in creates an account (username from `preferred_username`, display name from `name`), pending unless `AUTH_OIDC_NEW_ACCOUNTS=active`. `POST /auth/oidc/setup` makes the caller the first administrator with the setup token.
- `SessionService` holds the sessions that password and OpenID Connect sign-in issue (`RsAuth::sessions()`, `AuthService::session_service()`), and `OidcService` the OpenID Connect sign-in (`RsAuth::oidc()`, `AuthService::oidc()`); both `None` while their methods are off.
- The `ReplayRepository` port (`Ports::replays`, required while `oidc` is on; `SqlxReplayRepository` with Postgres storage, `MemoryStore` in the fakes): the record of exchanged ID tokens shared by every instance. `OidcService::purge`, and `AuthService::purge` deletes ended records too. Log `rsauth.oidc.release-failed`.
- `RsAuthBuilder::oidc_documents` (fetch the provider's documents with the application's own client) and, with the `testing` feature, `RsAuthBuilder::oidc_verifier`. The `testing` feature adds `Fakes::oidc`, `FakeVerifier::openid`, and `FAKE_ISSUER`.
- `AuthMethod::Oidc`, `Provider::Oidc`, `Identity::preferred_username` and `Identity::nonce`, `Ports::oidc`, `Principal::method` (builder), `OidcProvider`, `SetupStatus::oidc`, and `OIDC_ALGORITHMS`.
- Contracts: `SignInMethod::Oidc`, `SetupStatusResponse.oidc` (`OidcProviderResponse`: `name`, `issuer`, `clientId`), `OidcSessionRequest`, and `OidcSetupRequest`. `@rsauth/contracts` adds `oidcProviderResponseSchema`, `oidcSessionRequestSchema`, `oidcSetupRequestSchema`, `authRoutes.oidcSession`, and `authRoutes.oidcSetup`, and `SIGN_IN_METHODS` holds `"oidc"`.
- Storage: `auth.identities.provider` allows `oidc` (migration `20261205120000_allow_oidc_identities`).
- Email sign-in, the method `email`: `POST /auth/email/start` (`{ email }`, answered `202` `{ expiresInSecs }` for every address before the address is looked up) mails one challenge with an 8-character code (`ABCD-EFGH`, 40 bits) and a link; `POST /auth/email/verify` (`{ email, code }` or `{ token }`) redeems it once for a session (`methods` `{email}`), answered like `POST /auth/login`. Every failed redemption answers `401 INVALID_CODE`. `EmailService` (`RsAuth::email()`, `AuthService::email()`, `None` while the method is off): `start`, `verify_code`, `verify_token`, `change`, `confirm`, `setup`, `purge`; `start` and `change` return a `Delivery` that the caller sends after answering (the axum routes spawn it). At most 256 deliveries exist at once; further starts answer `429 RATE_LIMITED` for every address until one finishes.
- The `Mailer` port (`async fn send(&self, mail: &Mail) -> AuthResult<()>`), which the application implements; `RsAuthBuilder::mailer` passes it. RsAuth sends no mail itself and adds no mail or HTTP crate. `Mail` holds the recipient, subject, text, and HTML, and the code and link on their own; its `Debug` is redacted.
- Settings: `AUTH_EMAIL_SECRET` (required for `email`: at least 32 bytes, at least 10 distinct characters, no whitespace or placeholder words such as `changeme`, `example`, or `secret`, refused at startup otherwise), which keys the HMAC-SHA256 hashes codes and link tokens are stored as; `AUTH_EMAIL_SECRET_PREVIOUS` (optional, same rules, different from the current one), which only verifies challenges issued before a rotation (`EmailBuilder::previous_secret`); `AUTH_EMAIL_LINK_URL` (required for `email`; the application's page that POSTs the token when the person presses a button; the link carries the token as a fragment, `#token=<token>`, so it stays out of server logs), `AUTH_EMAIL_PRODUCT_NAME`, `AUTH_EMAIL_NEW_ACCOUNTS` (`off` by default, `pending`, `open`), `AUTH_EMAIL_TTL_MINUTES` (15), `AUTH_EMAIL_PER_HOUR` (5 challenges per mailbox, where plus-addressed variants such as `jane+tag@example.com` count against `jane@example.com`, for the limit only; also 5 address changes per account), and `AUTH_EMAIL_IP_PER_HOUR` (30 starts per client IP) (`EmailConfig::builder(link_url, secret)`, `EmailAccounts`, `AuthConfigBuilder::email`, `AuthConfig::email`); the builder also sets `max_attempts` (5 wrong codes per challenge). Failed redemptions count toward `AUTH_IP_FAILURE_LIMIT`.
- Accounts get an optional verified email: `POST /auth/email/change` (`{ email }`) and `POST /auth/email/confirm` (`{ code }`) let a signed-in person confirm an address, after which they can also sign in by email (password accounts too). `change` needs a recent sign-in: a session created within `AUTH_RECENT_SIGNIN_MINUTES` (default 10, 1 to 1440; `AuthConfig::recent_sign_in`, `AuthConfigBuilder::recent_sign_in`), otherwise `401 REAUTH_REQUIRED`; callers without a session (Microsoft sign-in) always get it, and pending accounts get `403 ACCOUNT_PENDING`. Besides the per-IP and per-mailbox limits, each account may start `AUTH_EMAIL_PER_HOUR` changes an hour, so `change` cannot mail arbitrary addresses at volume, also while new accounts are `off`. Confirming a new address mails a notice (`Purpose::Changed`, no code or link) to the account's previous verified address. Only a verified address selects an account. `POST /auth/email/setup` makes an email-signed-in caller the first administrator with the setup token.
- `Email` (validated, lowercase, masked in `Debug` and `Display`; `Email::mailbox` is the per-address limit key), `AuthMethod::Email`, `User::email`, `User::email_verified_at`, `User::verified_email`, `Challenge`, `ChallengeId`, `ChallengeKey`, `Purpose`, `Attempt`, the `EmailRepository` port (`Ports::emails`, `Ports::mailer`), `RateLimiter::per`, error codes `INVALID_CODE`, `EMAIL_TAKEN`, and `REAUTH_REQUIRED` (`AuthError::InvalidCode`, `AuthError::EmailTaken`, `AuthError::ReauthRequired`), `Principal::signed_in_at` (the session's creation; `Principal::signed_in`, `Principal::signed_in_within`). The `KeyedHasher` port (`Ports::keyed`, required while `email` is on; the facade fills it with `rsauth::ports::HmacHasher`, HMAC-SHA256 from `rsauth-crypto`, under its `crypto` feature). `Challenge::attempt` and `EmailRepository::redeem` and `redeem_token` take the hashes under every accepted secret. The `testing` feature adds `FakeMailer` (`Fakes::mailer`), and `FakeTokens` implements `KeyedHasher`.
- Contracts: `EmailStartRequest`, `EmailStartResponse`, `EmailVerifyRequest`, `EmailConfirmRequest`, `EmailSetupRequest`, `SignInMethod::Email`, and `UserResponse.email` (the verified address). `@rsauth/contracts` adds their schemas, `emailStartBodySchema`, `authRoutes.emailStart`, `emailVerify`, `emailChange`, `emailConfirm`, and `emailSetup`, and the new error codes (`INVALID_CODE`, `EMAIL_TAKEN`, `REAUTH_REQUIRED`).
- Storage: `auth.users.email` and `auth.users.email_verified_at` (unique case-insensitively among verified addresses) and `auth.email_challenges` (migration `20261206120000_create_email_challenges`), holding only HMAC-SHA256 hashes of codes and tokens keyed by `AUTH_EMAIL_SECRET`; `auth.email_challenges.mailbox` and `auth.oidc_exchanges` (migration `20261207120000_harden_email_and_oidc`).
- Logs: `rsauth.email.reauth-required`, `rsauth.email.sent`, `rsauth.email.not-mailed`, `rsauth.email.limited`, `rsauth.email.delivery-failed`, `rsauth.email.code-rejected`, `rsauth.email.token-rejected`, `rsauth.email.verified`, `rsauth.email.notice-sent`, `rsauth.email.notice-failed`, `rsauth.email.deliveries-full`, with addresses masked (`j***@example.com`); codes, tokens, and links are never logged.
- The example server mails through `LogMailer` (development only), which logs the masked recipient and the subject, and writes codes and links to the log only with the explicit flag `EXAMPLE_DEV_MAIL_LOG=true`.
- Logs: `rsauth.oidc.signed-in`, `rsauth.oidc.account-created`, `rsauth.oidc.token-rejected` (debug, with a reason, never the token), `rsauth.oidc.keys.fetched`, `rsauth.oidc.keys.fetch-failed`, and `rsauth.session.created` (with the method).
- End-to-end encryption key vault, off unless `AUTH_VAULT=true` (default `false`; `AuthConfig::vault`, `AuthConfigBuilder::vault`). While it is off there is no service, no routes, and no storage access (`RsAuth::vault()` and `AuthService::vault()` are `None`). Routes: `GET /auth/vault`, `POST /auth/vault` (needs a sign-in within `AUTH_RECENT_SIGNIN_MINUTES`), `PATCH /auth/vault` (add, replace, and remove slots in one atomic step), `POST /auth/vault/rotate`, `POST /auth/vault/disable`, and `POST /auth/vault/slots/{id}/used`. Every write but `used` carries the vault's `epoch` (a stale one answers `409 VAULT_CONFLICT`) and, after creation, a proof of key possession (`403 PROOF_INVALID`); the server stores only a SHA-256 verifier of the proof. A vault holds 1 to 24 slots of the kinds `passphrase` (at most one), `recovery_key`, and `security_key` (at most 10 each). Labels must be sent trimmed.
- `VaultService` (`create`, `get`, `change`, `rotate`, `disable`, `used`, and `status`, which gives application servers the account's current key id and epoch), with its inputs and results `NewVault`, `VaultChange`, `Rotation`, `SlotInput`, `KdfInput`, `Vault`, `KeySlot`, `VaultStatus`, and `SlotKind`; the ports `VaultRepository` (`Ports::vaults`, `SqlxVaultRepository` with Postgres storage, `MemoryStore` in the fakes) and `Digest` (`Ports::digest`, `ShaDigest` in `rsauth::ports`, the fakes' `tokens`).
- The new crate `rsauth-vault`, the client side of the vault: data key, slot wraps (XChaCha20-Poly1305 under keys from Argon2id, a recovery key, or a WebAuthn PRF output), the seal over the header, the proof, recovery keys, record encryption (`Keys::encrypt`, `Keys::decrypt`), and the `Legacy` trait for importing older wraps under another scheme. It is pure Rust on RustCrypto, does no IO, and builds for `wasm32-unknown-unknown`. The opt-in facade feature `vault` exposes it as `rsauth::vault`. `Keys::current` refuses a header older than the highest epoch a client has seen (`VaultError::Rollback`): the server cannot be trusted with epochs.
- The npm package `@rsauth/vault` (`packages/vault`): `rsauth-vault` compiled to WebAssembly (the unpublished crate `rsauth-vault-wasm`) with a typed wrapper for browsers, web views, and Node, checked against the Rust test vectors. Build its module with `make vault`.
- Contracts: `CreateVaultRequest`, `ChangeVaultRequest`, `RotateVaultRequest`, `DisableVaultRequest`, `VaultSlotRequest`, `VaultSlotResponse`, `VaultResponse`, `VaultKdf`, and `VaultSlotKind`. `@rsauth/contracts` adds their types and schemas (`vaultBodySchema` and the request schemas), `VAULT_SLOT_KINDS`, `authRoutes.vault`, `rotateVault`, `disableVault`, and `vaultSlotUsed`, and the new error codes.
- Error codes `VAULT_EXISTS` (409), `VAULT_MISSING` (404), `VAULT_CONFLICT` (409), `PROOF_INVALID` (403), and `LAST_SLOT` (422) (`AuthError::VaultExists`, `VaultMissing`, `VaultConflict`, `ProofInvalid`, `LastSlot`); `BuildError::VaultUnavailable`.
- Storage: `auth.vaults` and `auth.vault_slots` (migration `20261208120000_create_vaults`), holding only opaque values the clients send.
- Logs: `rsauth.vault.created`, `rsauth.vault.changed`, `rsauth.vault.rotated`, `rsauth.vault.disabled`, `rsauth.vault.reauth-required`, `rsauth.vault.proof-invalid`, `rsauth.vault.ports-missing`, `rsauth.vault.epoch-overflow`, `rsauth.vault.kind-unknown`, and in storage `rsauth.vaults.find.failed`, `rsauth.vaults.status.failed`, `rsauth.vaults.insert.failed`, `rsauth.vaults.save.failed`, `rsauth.vaults.delete.failed`, `rsauth.vaults.touch.failed`, `rsauth.vaults.decode.failed`; proofs, wraps, and keys are never logged.

### Changed

- First-run setup lasts while no active administrator (approved and enabled) exists, instead of while no account exists, so pending accounts do not end it. Password-only servers behave as before: their first account is always the administrator. `RegisterPolicy::decide` takes that count, and the generated setup token is logged while it is zero.
- The last-administrator guard counts only approved administrators.
- `GET /auth/setup` answers `registrationOpen: false` while password sign-in is off.
- The guard reads bearer tokens up to 16 KiB (was 512 characters), since Microsoft access tokens take a few KiB.
- `AuthService::verify` refuses pending accounts (`ACCOUNT_PENDING`); the guard calls the new `AuthService::identify`. Code that calls `verify` itself keeps refusing callers that may not use the application.
- Administration revokes sessions only while password sign-in is on; approving an account that is not pending changes nothing.
- Administration keeps the password operations only while password sign-in is on: `POST /admin/users` and `POST /admin/users/{id}/unlock` are not mounted otherwise, a password reset in `PATCH /admin/users/{id}` fails validation on `password`, and `AdminService::create` and `unlock` fail with `METHOD_DISABLED`.
- The library now makes one kind of outbound request: `rsauth-microsoft`'s fetch of the tenant's signing keys, only while Microsoft sign-in is on. `make boundaries` keeps HTTP clients out of every other crate.
- **Breaking: renamed from RustAuth to RsAuth.** Crates `rsauth`, `rsauth-core`, `rsauth-crypto`, `rsauth-postgres`, `rsauth-contracts`, and `rsauth-axum`; facade types `RsAuth` and `RsAuthBuilder`; the npm package `@rsauth/contracts`; log and error keys `rsauth.*` (for example `rsauth.setup.token-issued`, `rsauth.login.locked`); OpenAPI schema names `rsauth.*`, operation ids `rsauth_*`, and tags `rsauth.auth` and `rsauth.admin`; the upgrade harness variables `RSAUTH_UPGRADE_*`.
- **Breaking: the default features are `postgres` only.** The axum adapter (routes, guard, extractors, `HttpError`) is the opt-in `axum` feature.
- **Breaking: `client_ip` takes the `X-Forwarded-For` values as strings** instead of an axum `HeaderMap`, and is available without the `axum` feature.
- `rsauth.client.peer-unknown` is now logged by the core, once per process, the first time a per-IP limit (`RateLimiter::check`, the sign-in failure limit) meets a request without a client address, so applications without axum see it too. The axum adapter no longer logs it separately.
- `make boundaries` and CI check that the facade's default features pull in no HTTP or OpenAPI crate, and CI tests the facade with its default features alone.
- Unchanged: the `auth` schema and its migrations, the `AUTH_*` variables, the routes, JSON fields, and error codes, and the advisory lock that serializes registration and the last-administrator guard (it keeps the key it had).

- Sessions are shared by the methods that issue them: the session routes (`POST /auth/logout`, `GET /auth/sessions`, `DELETE /auth/sessions/{id}`, `POST /auth/sessions/revoke-others`) are mounted while `password` or `oidc` is on, and a session verifies only while every method it was established with is on. Password sessions behave as before.
- Administration revokes sessions while `password` or `oidc` is on.
- Sessions are also shared with email sign-in: the session routes are mounted, and administration revokes sessions, while `password`, `oidc`, or `email` is on.
- `rsauth-oidc` is the second crate allowed to make outbound requests (the provider's discovery document and keys, only while `oidc` is on); `make boundaries` keeps HTTP clients out of every other crate.

- `AUTH_RECENT_SIGNIN_MINUTES` also bounds how old the sign-in may be when creating a vault.
- The workspace `argon2` dependency has `default-features = false`; `rsauth-crypto` enables the defaults itself, and `rsauth-vault` only `alloc` and `zeroize`.

### Deprecated

- `AuthService::register`, `login`, `logout`, `change_password`, `sessions`, `revoke`, and `revoke_others`: use the same methods on `RsAuth::password()` (or `AuthService::password()`). They still work while password sign-in is on and fail with `METHOD_DISABLED` otherwise.

### Upgrade Notes

- Schema: expand only. Adds `auth.identities` and the nullable `auth.users.pending_since`; rolling back to 0.1.0 with `allow_newer_schema(true)` is safe. Version 0.1.0 does not know pending accounts: it shows them as plain accounts, and they cannot sign in there (they have no password). This release may be skipped.
- Nothing changes for a server that keeps the default `AUTH_METHODS=password`, apart from the Rust API changes below and one build change for applications that turn on the opt-in `microsoft` feature: it turns on rustls's `ring` provider. An application that also has rustls's `aws-lc-rs` provider and calls `rustls::ClientConfig::builder()` or `ServerConfig::builder()` itself must install one provider at startup (`rustls::crypto::ring::default_provider().install_default()`), or turn the feature off (`default-features = false, features = ["axum", "postgres"]`) if it never uses Microsoft sign-in. Applications whose rustls already uses ring (the RustInit template's sqlx setup) need nothing.
- Microsoft-linked accounts: delete removes the link, and the person's next token creates a new account. Disable accounts to keep people out.
- Rust API changes for code that uses these directly (an application that only builds `RsAuth`, mounts its router and guard, and reads `AuthUser` needs none of them):
  - `Principal::session_id` is an `Option<SessionId>` (`None` for Microsoft callers); compare with `Some(id)`. `Principal` gained `method` and `pending`; `Principal::new` is unchanged and `Principal::external` builds a caller without a session.
  - Move password calls from `auth.service()` to `auth.password()` (the old ones are deprecated, see above).
  - `AdminService::new(ports)` became `AdminService::new(ports, &config)`.
  - `SetupStatus` gained `methods`, is `#[non_exhaustive]`, and is no longer `Copy`.
  - Custom storage: `User` gained `pending_since` (set it to `None`), `UserPatch` gained `approve` (clear `pending_since` when set), and `UserRepository::administrators` has a default that counts any account as one, which is right only while no pending accounts exist. Microsoft sign-in also needs an `IdentityRepository` (`Ports::identities`). A custom `TokenIssuer` must issue tokens without `.`, which now marks Microsoft tokens.
  - Code that builds the contract structs by hand (tests, mostly): `UserResponse` gained `pending`, `SetupStatusResponse` gained `methods` and is no longer `Copy`.
- Web clients: regenerate nothing; `@rsauth/contracts` at the same ref parses the new fields. Show only the sign-in options in `SetupStatusResponse.methods`, and handle `pending` and `ACCOUNT_PENDING` if Microsoft sign-in creates pending accounts.
- To turn on Microsoft sign-in, follow [Microsoft Sign-In](./docs/integration.md#11-microsoft-sign-in) in the integration guide: an Entra ID registration with v2.0 access tokens and an API scope, the `AUTH_MICROSOFT_*` variables, and outbound HTTPS to the sign-in host.
- Recommended for every application: compile `argon2` and `blake2` with `opt-level = 3` in its root `[profile.dev]` ([Test the Application](./docs/integration.md#9-test-the-application)). Cargo ignores the library's own profiles, and unoptimised Argon2id makes every hash in tests and development sign-ins about 17 times slower.
- OpenID Connect sign-in is off unless `oidc` is in `AUTH_METHODS`; nothing changes for other servers. To turn it on, follow [OpenID Connect Sign-In](./docs/integration.md#12-openid-connect-sign-in): a public client with PKCE at the provider, the `AUTH_OIDC_*` variables, the facade feature `oidc` (which turns on rustls's `ring` provider, see the Microsoft note above), and outbound HTTPS to the provider. Changing `AUTH_OIDC_ISSUER` later (even a trailing slash) links people to new accounts.
- Schema for OpenID Connect: expand only (migration `20261205120000_allow_oidc_identities` widens a `CHECK`). Rolling back to an earlier build with `allow_newer_schema(true)` keeps OpenID Connect sessions verifying there while password sign-in is on, since it does not check a session's method; disable those accounts first if that matters. The down migration deletes `oidc` identity links.
- Rust API changes for code that uses these directly: `SignInMethod::ALL` has three entries; `Fakes` has a new public field `oidc` (code that builds `Fakes` with a struct literal adds it); `Identity` has the public fields `preferred_username` and `nonce` (code that builds it with a struct literal uses `Identity::new` or sets them to `None`); `SetupStatusResponse` and `SetupStatus` gained `oidc`. Custom `IdentityVerifier`s for Microsoft need no change.
- Email sign-in is off unless `email` is in `AUTH_METHODS`; nothing changes for other servers. To turn it on, follow [Email Sign-In](./docs/integration.md#13-email-sign-in): implement `Mailer` in the application, pass it with `RsAuthBuilder::mailer` (without it `build()` fails with `MethodUnavailable`), set `AUTH_EMAIL_SECRET` to at least 32 random bytes from the secret store (the same on every instance; `openssl rand -base64 32`), set `AUTH_EMAIL_LINK_URL` to a page that POSTs the token only when a button is pressed, and decide `AUTH_EMAIL_NEW_ACCOUNTS`. The web app handles `401 REAUTH_REQUIRED` from `POST /auth/email/change` by asking the person to sign in again. Deployments that ran a build of this branch before the hardening: challenges stored with plain SHA-256 stop verifying (people request a new mail), and `AUTH_EMAIL_SECRET` must be set before they start. Existing accounts have no email until their owners confirm one with `POST /auth/email/change` and `/auth/email/confirm`.
- Schema for email sign-in and OpenID Connect replay protection: expand only (migration `20261206120000_create_email_challenges` adds two nullable columns to `auth.users` and the table `auth.email_challenges`; migration `20261207120000_harden_email_and_oidc` adds the nullable `auth.email_challenges.mailbox`, two indexes, and the table `auth.oidc_exchanges`). Earlier builds ignore both; rolling back with `allow_newer_schema(true)` keeps email sessions verifying there while password sign-in is on, since they do not check a session's method; disable those accounts first if that matters. The down migration drops the table and the columns.
- Rust API changes for code that uses these directly: `User` has the public fields `email` and `email_verified_at` (custom storage and struct literals set them to `None`); `Ports` gained `emails`, `mailer`, `keyed`, and `replays` (set them with its builder; custom ports with `oidc` on need `replays`, or `build()` fails with `MethodUnavailable`); `EmailConfig::builder` takes the secret; `Principal` has the public field `signed_in_at` (it is `#[non_exhaustive]`; principals built with `Principal::new` in tests that call `EmailService::change` add `.signed_in(now)`); `Fakes` has the public field `mailer`; `UserResponse` has `email`; `SignInMethod::ALL` has four entries; `AuthMethod` matches need the arm `Email` only where they are exhaustive inside the workspace (it is `#[non_exhaustive]`).
- The key vault is off unless `AUTH_VAULT=true`; nothing changes for other servers. To turn it on, follow [Encrypting Application Data](./docs/integration.md#14-encrypting-application-data): set `AUTH_VAULT=true` on every instance, have clients use `rsauth::vault` (feature `vault`), and have the application's server refuse plaintext and other key ids while `VaultService::status` returns a key. Clients should remember the highest epoch they saw and call `Keys::current`. Removing a slot does not revoke a copy of its wrap someone already holds: only rotation does.
- Schema for the vault: run migrations (`rsauth::migrate`); the new migration `20261208120000_create_vaults` adds the tables `auth.vaults` and `auth.vault_slots`. It is expand only and runs whether or not `AUTH_VAULT` is on, so every instance needs the migrated schema before it starts (`build()` fails with "Auth schema is out of date: run migrations" otherwise). Earlier builds ignore the tables; rolling back with `allow_newer_schema(true)` is safe, but the earlier build then offers no vault. The down migration deletes every vault.
- Rust API changes for code that uses these directly: `Ports` gained the fields `vaults` and `digest` (applications that build `Ports` by hand set them with its builder; custom ports with `AUTH_VAULT` on need both, or `build()` fails with the new `BuildError::VaultUnavailable`); `Fakes::ports` sets them. `AuthError` gained `VaultExists`, `VaultMissing`, `VaultConflict`, `ProofInvalid`, and `LastSlot`, which the `#[non_exhaustive]` enum already requires a wildcard arm for. Web clients handle the new codes generically or as the guide says.
- Build change: the workspace `argon2` dependency now has `default-features = false`, and `rsauth-crypto` enables the defaults. Applications that depend on the facade see no change; code that depends on the workspace line `argon2` directly (the template's own dependency table) and relies on its default features must enable them on its own entry.
- The upgrade harness writes manifest format 2 (with Microsoft-linked accounts) and needs the `testing` feature (`scripts/check-upgrade.sh` passes it); its `check` still reads format 1.

#### Renamed From RustAuth

- Names in the 0.1.0 entry below are the ones that release shipped with.

1. Cargo: replace `rustauth = { git = "https://github.com/host39/lib-rustauth", ... }` with `rsauth = { git = "https://github.com/host39/rsauth", tag = "<this release>" }`, keeping `default-features = false` and each member's features. A member that relied on the default features and uses anything of the axum adapter (`router`, `guard`, `AuthUser`, `OptionalAuthUser`, `HttpError`, `JsonBody`, `QueryParams`, `request_scope`, `REQUEST_ID_HEADER`, `AUTH_TAG`, `ADMIN_TAG`, `SECURITY_SCHEME`) adds `features = ["axum", "postgres"]`; one that uses only `rsauth::contracts` adds `features = ["contracts", "postgres"]`.
2. Rust: `rustauth::` becomes `rsauth::`, `RustAuth` becomes `RsAuth`, and `RustAuthBuilder` becomes `RsAuthBuilder`. A call `client_ip(peer, &headers, proxies)` becomes `client_ip(peer, headers.get_all("x-forwarded-for").iter().filter_map(|value| value.to_str().ok()), proxies)`.
3. Web: install `@rsauth/contracts` from `github:host39/rsauth#<this release>&path:packages/contracts` in place of `@rustauth/contracts`, and rename it in imports, re-exports, and bundler `source.include` patterns.
4. Operations: log filters, alerts, and runbooks on `rustauth.*` keys move to `rsauth.*`. The generated setup token is now logged as `rsauth.setup.token-issued`.
5. API documentation and generated clients: OpenAPI schema names, operation ids, and tags change from `rustauth` to `rsauth`. Paths, bodies, and error codes do not, so clients that only call the routes need no change.

## [0.1.0] - 2026-11-27

The first release.

Licensed under MIT.

### Added

#### Rust Library

- The `rustauth` facade crate, the only supported Rust surface. `RustAuth::builder()` takes the application's `PgPool` (`pool`) or custom ports (`ports`), the settings (`config`), and `allow_newer_schema`; `build()` checks the `auth` schema and starts the services. A built `RustAuth` gives `router()`, `guard()`, `service()` (`AuthService`), `admin()` (`AdminService`), `limiter()`, and `config()`.
- Features: `axum` and `postgres` (default), `migrate` (only `migrate` and `schema_status`, without HTTP, OpenAPI, or hashing crates), `contracts`, `crypto`, `testing` (in-memory fakes of every port), and `ts` (`ts_rs::TS` on the contracts).
- `rustauth::migrate(&pool)` applies the embedded migrations, and `rustauth::schema_status(&pool)` compares the applied ones with them. `rustauth::VERSION` holds the library version.
- Username and password sign-in with Argon2id hashes (`argon2` 0.6 defaults, run off the async threads behind a semaphore). Unknown usernames are checked against a dummy hash and get the same error, so neither timing nor messages reveal accounts.
- Opaque 256-bit bearer session tokens, stored only as SHA-256 hashes and revocable at once. Sessions slide for 30 days up to 90 days from sign-in, record the client IP and user agent, and are rebuilt into a `Principal` from the database on every request.
- First-run setup: while no account exists, registration needs the setup token (configured, or generated and logged once at startup) and creates the first administrator. Later registrations follow `AUTH_REGISTRATION_OPEN` and create plain users.
- Roles `administrator`, `manager`, and `user`, ordered by privilege: `Principal::has_role`, `Principal::require`, `AuthUser::require`, and `guard().require(role)`.
- Account administration: list, get, create with a temporary password, change display name, role, or disabled state, reset the password, unlock, and delete. The last enabled administrator cannot be removed, disabled, or demoted, and every change revokes the account's sessions.
- Session management: the caller's own sessions (current one flagged), revoke one, revoke all others; a password change revokes every other session.
- Brute-force protection: account lockout after 5 wrong passwords within 15 minutes (each check reserved before the password is checked, so concurrent attempts get no extra guesses), doubling up to 24 hours; unknown usernames lock the same way; per-IP failure limits and per-IP request limits on the public routes, with trusted-proxy handling.
- `AuthService::purge` deletes expired sessions and failure records of unknown usernames that no longer count.
- `guard().optional()`, `OptionalAuthUser`, `client_ip`, and `request_scope` for applications that need them.
- Lenient readers: a newer release's rows keep working (an unknown sign-in method is skipped, an unknown assurance level reads as `aal1`, an unknown role as `user`).
- Structured logs under `rustauth.*` dotted keys (for example `rustauth.login.failed`, `rustauth.login.locked`, `rustauth.setup.token-issued`); passwords, tokens, and hashes are never logged.
- Dependency versions matching the RustInit template: `axum` 0.8.9, `sqlx` 0.9.1, `utoipa` 6.0.0, `utoipa-axum` 0.3.0, `ts-rs` 12.0.1, `tokio` 1.48. The library turns on no sqlx TLS backend and makes no outbound HTTP calls. Minimum Rust version 1.94.

#### HTTP Routes

Relative to where the application mounts `auth.router()` (for example `/api`):

| Route | Auth | Purpose |
| --- | --- | --- |
| `GET /auth/setup` | public | `needsSetup` and `registrationOpen`, for first-run screens |
| `POST /auth/register` | public | Create an account and sign in (`setupToken` while no account exists) |
| `POST /auth/login` | public | Sign in with username and password |
| `POST /auth/logout` | user | Revoke the current session |
| `GET /auth/me` | user | The caller's account |
| `PATCH /auth/me` | user | Change the display name |
| `POST /auth/password` | user | Change the password; revokes the other sessions |
| `GET /auth/sessions` | user | The caller's sessions |
| `DELETE /auth/sessions/{id}` | user | Revoke one session |
| `POST /auth/sessions/revoke-others` | user | Revoke every other session |
| `GET /admin/users` | administrator | Paginated account list |
| `POST /admin/users` | administrator | Create an account with a temporary password and a role |
| `GET /admin/users/{id}` | administrator | One account |
| `PATCH /admin/users/{id}` | administrator | Display name, role, disabled state, password reset (also unlocks) |
| `POST /admin/users/{id}/unlock` | administrator | Clear the lockout |
| `DELETE /admin/users/{id}` | administrator | Delete the account |

- Bodies use the RustInit envelopes: `{ "data": ... }`, `{ "items": [...], "total": n }`, and an empty `204` for revocations, unlock, and delete. Error bodies are `{ "error", "code", "field", "details", "requestId" }`; `429` responses carry `Retry-After` and `details.retryAfterSecs`, and `401` responses `WWW-Authenticate: Bearer`.
- Error codes: `INVALID_CREDENTIALS`, `UNAUTHORIZED`, `FORBIDDEN`, `VALIDATION_ERROR`, `ENTITY_NOT_FOUND`, `USERNAME_TAKEN`, `USER_IN_USE`, `SETUP_REQUIRED`, `REGISTRATION_CLOSED`, `LAST_ADMINISTRATOR`, `RATE_LIMITED`, `ACCOUNT_LOCKED`, `PAYLOAD_TOO_LARGE`, `UNSUPPORTED_MEDIA_TYPE`, `INTERNAL_ERROR`.
- OpenAPI: schemas named `rustauth.*`, operation ids `rustauth_*`, tags `rustauth.auth` and `rustauth.admin`, and the `bearerAuth` security scheme, so the routes merge into the application's document without collisions.
- `X-Request-Id` from the request is echoed as `requestId` in error bodies.

#### Configuration

`AuthConfig::parse(&env)` reads these variables; `AuthConfig::builder()` sets the same values in code.

| Variable | Default | Purpose |
| --- | --- | --- |
| `AUTH_REGISTRATION_OPEN` | `false` | Allow sign-ups after the first (administrator) account |
| `AUTH_SETUP_TOKEN` | random, logged once at startup | Token required for the first registration |
| `AUTH_SESSION_TTL_DAYS` | `30` | Sliding session lifetime |
| `AUTH_SESSION_MAX_DAYS` | `90` | Absolute session lifetime |
| `AUTH_TRUSTED_PROXIES` | empty | Comma-separated IPs or CIDRs whose `X-Forwarded-For` is trusted |
| `AUTH_LOCKOUT_THRESHOLD` | `5` | Wrong passwords within the failure window before the account locks |
| `AUTH_LOCKOUT_MINUTES` | `15` | First lockout length (doubles with each lockout) |
| `AUTH_LOCKOUT_MAX_MINUTES` | `1440` | Longest lockout |
| `AUTH_IP_FAILURE_LIMIT` | `30` | Failed sign-ins per client IP per 15 minutes |
| `AUTH_RATE_LIMIT_PER_MINUTE` | `60` | Requests per client IP per minute to the public auth routes |

Two settings exist only on the builder: `failure_window` (15 minutes) and `touch_interval` (1 hour).

#### Database Schema

Every table lives in the Postgres schema `auth`, which the migrations create. The applied migrations are recorded in `auth._sqlx_migrations`, apart from the application's own `_sqlx_migrations`.

| Migration | Creates |
| --- | --- |
| `20261126170000_create_auth_tables` | `auth.users` (unique index `users_username_key` on `lower(username)`), `auth.password_credentials`, and `auth.sessions` (indexes on `user_id` and `expires_at`) |
| `20261126200000_create_login_failures` | `auth.login_failures`, the lockout state of usernames without an account |

`auth.users (id uuid primary key)` is the stable database contract: application tables may declare `REFERENCES auth.users (id) ON DELETE CASCADE`, and no release renames, retypes, or drops it.

#### Web Package

- `@rustauth/contracts` 0.1.0, installed from git (`github:host39/lib-rustauth#<tag>&path:packages/contracts`): TypeScript types generated from the Rust DTOs, Zod schemas that `satisfies` them, `authRoutes`, `AUTH_ERROR_CODES`, `USER_ROLES`, `REQUEST_ID_HEADER`, `hasRole`, and `retryAfterSecs`. It ships TypeScript sources and needs `zod` 4 as a peer dependency.
- Response schemas accept a newer server within the same major version: unknown fields are dropped and an unknown role reads as `user`.

#### Documentation

- The [design](./docs/design/rsauth.md), the [integration guide](./docs/integration.md), [ADRs](./docs/adr/README.md), and the example server (`examples/server`).

### Upgrade Notes

#### How to Upgrade an Application

1. Read the "Upgrade Notes" of every release after the one you run, up to the target, oldest first. Each one says whether its schema change is expand only (safe to roll back across with `allow_newer_schema(true)`), whether it must not be skipped, and which code changes it needs.
2. Bump the `tag` of `rustauth` in `Cargo.toml` and of `@rustauth/contracts` in `package.json` together, in one commit. Run `cargo tree -d`: it should list no second copy of `axum`, `sqlx`, or `utoipa` (a release that moves one of them to a new major version says so here).
3. Make the code changes the notes list. They stay inside the application's one rustauth adapter module when the application keeps all rustauth usage there.
4. Run the migrate step (`rustauth::migrate(&pool)`, then the application's own migrations). New auth migrations apply automatically; applied ones never change.
5. Run the full test suite, including the database tests, which run the same migrate step.
6. Deploy: run the migrate step before the new version serves traffic. `RustAuth::build()` refuses to start while auth migrations are pending ("Auth schema is out of date: run migrations"). Instances of the previous version keep working against the migrated schema during a rolling deploy, because breaking schema changes ship as expand, then contract, across two releases.
7. Rolling back: once the new migrations ran, the previous version refuses to start ("Auth schema is newer than this version of rustauth") unless it is built with `allow_newer_schema(true)`. Allow it only when every release rolled back across is marked expand only. Never revert auth migrations or edit `auth` tables by hand: the library owns the schema.
8. Skipping releases is fine unless a release says it must not be skipped (it contracts what an earlier release expanded). Then upgrade to that earlier release first, deploy it everywhere, and continue from there.

#### This Release

- First release; there is no earlier release to upgrade from. Pin `rustauth = { git = "https://github.com/host39/lib-rustauth", tag = "v0.1.0" }` and `@rustauth/contracts` at `#v0.1.0`, and follow the [integration guide](./docs/integration.md).
- Schema: expand only. Creates the `auth` schema with the two migrations listed above.
- Applications that pinned a pre-release `rev`: the auth migrations were only ever added, never edited, so the migrate step brings the schema up to date (it adds `auth.login_failures` when missing). Rust names may have changed before the first tag; the integration guide shows the released ones.

[Unreleased]: https://github.com/host39/rsauth/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/host39/rsauth/releases/tag/v0.1.0
