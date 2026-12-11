# ADR-003: Sign-In Methods Chosen at Startup, and Microsoft Sign-In

## Status

Accepted

## Context

Applications need sign-in with Microsoft Entra ID (single sign-on with the organization's accounts) besides username and password. Some deployments want only one of them, some both. The forces:

- **Isolation.** When a server runs only Microsoft sign-in, a flaw in password sign-in (hashing, lockout, sessions) must be impossible to trigger there, and the other way round. Turning a method off must remove it, not hide it behind a flag that every request still passes through.
- **Choice at startup.** The operator picks the methods with configuration, without rebuilding the application.
- **How web clients already work.** Single-page applications sign in with MSAL and hold a Microsoft access token for the application's API scope; the API checks that token against the tenant's published signing keys on every request. Applications moving to RsAuth keep that flow.
- **Who may use the application.** The library knows nothing about the application. Some applications let everyone in the tenant in; some want an administrator to approve each new person; some collect more details first. The library has to create an account it can refer to, and leave the decision to the application.
- **Outbound requests.** v0.1 made no outbound HTTP calls and kept `reqwest` out. Checking Microsoft tokens needs the tenant's signing keys, which Microsoft publishes over HTTPS and rotates.

## Decision

### Methods

- `AUTH_METHODS` (default `password`) lists the enabled methods. Each method is its own core service: `PasswordService` (registration, sign-in, sessions, password changes, lockout; since [ADR-011](./011-opaque-password-authentication.md) `OpaqueService`, with sessions in `SessionService`) and `MicrosoftService`. `AuthService` holds only the enabled ones and serves what they share: the dispatch of bearer tokens, setup status, the caller's account, approval, and account reads.
- A method that is off has no service object, no routes, and no token checks. Its settings are not read. Password sign-in off means no password work at startup (no OPAQUE setup read); Microsoft sign-in off means no verifier, no key fetch, and no HTTP client.
- `AuthService::identify` (used by the guard) sends a bearer token with a `.` (a JSON Web Token) only to Microsoft sign-in and any other token only to the session lookup of password sign-in. While a method is off, its kind of token is refused before it is read, so while password sign-in is off no existing session verifies. `AuthService::verify` does the same and also refuses pending accounts, the safe default for code outside the guard.
- Administration operations that belong to password sign-in (create with a temporary password, password reset, unlock; since ADR-011 invite, enroll, and unlock) exist only while password sign-in is on, and administration revokes sessions only while it is on. Sessions left from before verify again if password sign-in is turned back on within their lifetime; their accounts' current role and state still apply, since the principal is read from the database on every request.
- The facade's `microsoft` feature (opt-in since [ADR-004](./004-functions-first.md)) compiles the verifier and its HTTPS client in; a crate that only migrates (`migrate` feature) stays free of them. Startup selection stays the mechanism that decides what runs.

### Microsoft Sign-In

- **Access tokens on every request, no RsAuth session.** The guard checks the Microsoft token each time and builds the `Principal` from the database, as for sessions. Revoking access means disabling the account in RsAuth (effective on the next request) or in Entra ID (effective when the token expires, about an hour).
- **Strict checks.** Only RS256; the key comes from the tenant's key set by `kid`; then `ver` `2.0`, `iss` of the configured tenant, `tid`, `aud` (client id, `api://<client-id>`, or configured extras), `azp` among the allowed client apps when `AUTH_MICROSOFT_CLIENTS` is set, `exp` and `nbf` with a minute of skew, `scp` with the configured scope (so app-only tokens fail), and a GUID `oid`. Claims are parsed only after the signature checks out. Only single-tenant registrations are supported.
- **Accounts by stable ids.** `auth.identities` links (provider, tenant id, object id) to `auth.users (id)`. Email and name only seed a new account's username and display name; they never select an account.
- **Pending accounts.** The first token of someone without an account creates one with role `user` and `pending_since` set (or approved at once with `AUTH_MICROSOFT_NEW_ACCOUNTS=active`). The guard answers pending accounts `403 ACCOUNT_PENDING` except on `GET /auth/me` and on application routes behind `guard().admit_pending()`. The application approves with `AuthService::approve`, or an administrator with `POST /admin/users/{id}/approve`.
- **First administrator.** First-run setup lasts while no active administrator (approved, enabled) exists. With Microsoft sign-in, `POST /auth/microsoft/setup` with the setup token makes the caller the first administrator; it takes the same advisory lock as password registration, so setup is decided once across both methods.
- **Keys.** The new crate `rsauth-microsoft` fetches the key set with hyper and rustls on ring, which axum and sqlx already bring, from the configured cloud's fixed sign-in host only (`AUTH_MICROSOFT_CLOUD`: global, US Government, or China). It honours `HTTPS_PROXY` and the platform's root certificates, follows no redirects, and reads at most 256 KiB. Keys stay fresh for a day and then keep answering while one refresh runs behind them; an unknown `kid` refreshes them at most once per five minutes, with one fetch for concurrent requests, in a task of its own so a cancelled request cannot abort the fetch and skip the cooldown; while refreshes fail, stored keys are used for up to three days. Applications can supply the keys themselves (`microsoft_keys`).
- **Token parsing with ring.** The compact JWS is parsed by a small, strict parser and the signature checked with ring's RSA PKCS#1 SHA-256 verification (2048 to 8192-bit keys), instead of a general JWT crate.

## Consequences

### Positive

- A deployment with one method contains no reachable code of the other: no routes, no objects, no token parsing. Tests seal the disabled method's ports and fail if any of them is called.
- Existing MSAL clients work unchanged: they send the same access token they sent before.
- The application decides what a new person may do, without RsAuth knowing about its registration steps.
- The library still makes only one kind of outbound request, to one host per deployment, through crates already in the dependency tree.

### Negative

- Microsoft-signed-in callers have no session to list or revoke; their access ends when the token expires or the account is disabled. Deleting their account does not end it: the next token creates a new account (pending by default).
- The `microsoft` feature turns on rustls's `ring` provider in every application that turns it on; one that also has the `aws-lc-rs` provider must install a process-wide provider before calling `ClientConfig::builder()` or `ServerConfig::builder()`.
- Every request with a Microsoft token costs an RSA verification and one database read; the first request of a new person also writes an account.
- `Principal::session_id` became an `Option`, `AdminService::new` takes the configuration, and setup counts active administrators instead of accounts: applications that use these directly need the upgrade notes.
- Multi-tenant registrations, v1.0 tokens, and app-only tokens are not supported.

### Neutral

- The upgrade harness seeds and checks Microsoft-linked accounts (manifest format 2), so later releases must keep them working.
- Pending accounts exist only through identity provider sign-in; password registration still creates approved accounts.

## Alternatives Considered

- **Exchanging the Microsoft token for a RsAuth session.** One verification at sign-in, revocable sessions, and the session list for every method. Rejected for now: clients would change from the MSAL flow they use today, and the session path would run for Microsoft callers too. It can be added later as another route of Microsoft sign-in.
- **Cargo features per method.** Removes a disabled method's code from the binary. Not chosen: the operator should pick methods without a rebuild. The runtime isolation above already keeps the code unreachable.
- **A general JWT crate (`jsonwebtoken`).** Newer versions need a choice between aws-lc-rs (a C build) and RustCrypto's `rsa`; the parts RsAuth needs are small, and pinning RS256 by hand leaves no algorithm to confuse.
- **`reqwest` for the key fetch.** Simpler code and built-in proxy support, but a large new dependency tree; hyper and rustls are already there.
- **Creating approved accounts by default.** Rejected as the default: an application that forgets to restrict who may sign in in Entra ID would let everyone in the tenant in. `active` is one setting away.

## References

- [Design: Sign-In Methods](../design/rsauth.md#sign-in-methods)
- [Integration guide: Microsoft Sign-In](../integration.md#11-microsoft-sign-in)
- Microsoft identity platform: access token claims reference and signing key rollover
