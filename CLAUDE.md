# CLAUDE.md

RsAuth: a reusable authentication and authorization library for Rust applications on sqlx and Postgres. It is functions first: applications add the `rsauth` crate, run its migrations, and call its services and request helpers from any HTTP framework (or none); axum applications can turn on the opt-in `axum` feature to mount its router and guard. Sign-in methods (`password`, `microsoft`, `oidc`, `email`, `passkey`) are chosen at startup with `AUTH_METHODS`; each has its own service, built only while enabled. The design is [docs/design/rsauth.md](./docs/design/rsauth.md); read it before changing behavior, and [ADR-004](./docs/adr/004-functions-first.md) for why axum is opt-in.

## Commands

Run these yourself from the repo root to verify work:

| Command | Checks |
| --- | --- |
| `make lint` | rustfmt, Clippy (`-D warnings`), Rust import paths, Biome, markdownlint |
| `make type-check` | `cargo check` (all targets, all features) + `tsc` |
| `make test` | `cargo test --workspace` + TypeScript tests |
| `make boundaries` | Crate dependency rules in `boundaries.config.mjs`, and no HTTP or OpenAPI crate under the facade's default features (`scripts/check-defaults.sh`) |
| `make contracts` | Regenerates `packages/contracts/ts/generated/` after contract changes |
| `make vault` | Builds `@rsauth/vault` (`packages/vault/pkg`); `make type-check` and `make test` run it first |
| `make package` | Installs `@rsauth/contracts` from git (the committed HEAD) into a scratch app and type-checks it |
| `make check` | format + lint + type-check + test + boundaries |
| `make ci` | lint + type-check + test + boundaries + contract drift + package check, without writes |
| `make test-db` | Tests marked `#[ignore]` that need Postgres (`DATABASE_URL`, default the maintenance database `localhost:5433/postgres`; each test gets a throwaway database) |

Run `make check` before considering work done. If a check needs infrastructure that is not running (Postgres for `test-db`), say so instead of skipping it silently. Point `make test-db` at another server with `make test-db DATABASE_URL=postgres://.../postgres`.

**User-only** (these start Docker or delete data): give the user the command instead of running it.

| Command | Purpose |
| --- | --- |
| `pnpm db:start` / `pnpm db:stop` | Start or stop the local Postgres from `docker-compose.yml` (host port 5433) |
| `pnpm db:reset` | Recreate the local Postgres volume |
| `make install` / `make update` | Install or update pnpm and Cargo dependencies |
| `make clean` | Remove build output, dependencies, and the database volume |

## Package Map

| Path | Role |
| --- | --- |
| `crates/rsauth-core` | Domain: value objects, entities, `Principal`, ports, services (`AuthService` for what every method shares, `SessionService` for the sessions of password and OpenID Connect sign-in, `MicrosoftService`, `OidcService`, `AdminService`, `VaultService` (while `AUTH_VAULT` is on), `MfaService` (while `AUTH_MFA` is on: TOTP, recovery codes, security keys while `AUTH_MFA_WEBAUTHN` is on, the second sign-in step, step-up), `OpaqueService` (password sign-in, OPAQUE only, while `password` is enabled), `RecoveryService` (password recovery by email, while `password` and `email` are enabled and `AUTH_PASSWORD_RECOVERY_URL` is set), `SignupService` (self-signup with administrator approval, while `AUTH_SIGNUP_LINK_URL` is set), `PasskeyService` (usernameless passkey sign-in, while `passkey` is enabled), `LoginGuard`, `RateLimiter`), `AuthError` (with `status` and `public_message`), framework-free request helpers (`bearer`, `client_ip`); in-memory fakes under the `testing` feature |
| `crates/rsauth-crypto` | Session `TokenIssuer`, SHA-256 `Digest`, and `MfaCipher` (XChaCha20-Poly1305 for authenticator secrets, HMAC-SHA1 and HMAC-SHA256 for codes) (implements core ports) |
| `crates/rsauth-https` | Internal HTTPS fetch of the two provider adapters (`Fetcher`): hyper, rustls on aws-lc-rs with hybrid post-quantum key exchange ([ADR-010](./docs/adr/010-post-quantum-tls.md)), `HTTPS_PROXY`/`NO_PROXY`, `https` only (plus loopback `http` when asked); no other rsauth crate |
| `crates/rsauth-microsoft` | Microsoft Entra ID access token verifier (implements the core `IdentityVerifier` port) and `HttpsKeys`, the fetch of the tenant's signing keys on `rsauth-https`; token signatures on ring |
| `crates/rsauth-oidc` | OpenID Connect ID token verifier (implements the core `IdentityVerifier` port) and `HttpsDocuments`, the fetch of the provider's discovery document and keys on `rsauth-https`; token signatures on ring |
| `crates/rsauth-webauthn` | Opt-in WebAuthn verifier of security keys and passkeys ([ADR-009](./docs/adr/009-security-keys.md)): implements the core `PasskeyVerifier` port with its own CBOR, COSE, and attestation (`none`, `packed`) parsing on ring; pure, no IO, no OpenSSL, no rsauth crate but the core; the facade exposes it as `rsauth::webauthn` (feature `webauthn`) |
| `crates/rsauth-opaque` | OPAQUE password authentication, the only password protocol ([ADR-011](./docs/adr/011-opaque-password-authentication.md)): implements the core `OpaqueServer` port on `opaque-ke` (suite `opaque-v1`: ristretto255, 3DH with SHA-512, Argon2id) and holds the Rust client; pure, no IO, no rsauth crate but the core; the facade exposes it as `rsauth::opaque` (feature `opaque`, on by default) |
| `crates/rsauth-smtp` | Opt-in built-in SMTP mailer ([ADR-013](./docs/adr/013-smtp-mailer.md)): implements the core `Mailer` port with lettre (tokio executor, rustls on aws-lc-rs with hybrid post-quantum key exchange unless the application installed a default provider, bundled Mozilla roots) and reads the `AUTH_SMTP_*` variables (`SmtpConfig`, `SmtpBuilder`, `SmtpMailer`); a development log mode; no database, HTTP, OpenAPI, or other rsauth crate but the core; the facade exposes it as `rsauth::smtp` (feature `smtp`) |
| `crates/rsauth-vault` | Opt-in client side of the end-to-end encryption key vault ([ADR-007](./docs/adr/007-e2ee-vault.md)): data key, slot wraps, seal, proof, recovery keys, record encryption, and the WebAuthn PRF options and readers of security key slots (`prf`, [ADR-012](./docs/adr/012-vault-security-keys.md)); pure Rust on RustCrypto, no IO, no other rsauth crate, builds for wasm32; the facade exposes it as `rsauth::vault` (feature `vault`) |
| `crates/rsauth-postgres` | sqlx repositories and embedded migrations in the `auth` schema, tracked in `auth._sqlx_migrations` |
| `crates/rsauth-contracts` | Request and response DTOs (serde + utoipa; `ts-rs` under the `ts` feature) |
| `crates/rsauth-axum` | Opt-in axum adapter: router (`OpenApiRouter<S>` with its own state), guard layer, `AuthUser` extractors, `ConnectInfo` client info, `HttpError` responses; route tests in `tests/routes` |
| `crates/rsauth` | Facade: `RsAuth::builder()` (the composition root, with the startup schema check), `migrate`, curated re-exports; features `postgres` and `opaque` (default), `axum`, `microsoft`, `oidc`, `smtp`, `webauthn`, and `vault` (opt-in), `migrate`, `contracts`, `crypto`, `testing`, `ts`; |
| `crates/rsauth-vault-wasm` | wasm-bindgen bindings to `rsauth-vault` for `@rsauth/vault`; not published, no other rsauth crate |
| `packages/contracts` | npm package `@rsauth/contracts`: generated TS types + Zod schemas |
| `packages/vault` | npm package `@rsauth/vault`: `rsauth-vault` as WebAssembly with a typed wrapper; `make vault` builds `pkg/` (wasm32 target + `wasm-bindgen` CLI) |
| `examples/server` | Minimal axum application that uses the facade (docs and smoke tests) |
| `docs` | Design spec, integration guide, ADRs |

## Non-Negotiables

- **Generic by design.** Code, docs, examples, tests, table and column names, error codes, and configuration never mention a particular application. Application-specific data stays in the application, in its own tables that reference `auth.users (id)`. Examples use neutral names (`example`, `my-app`, `widgets`).
- Domain rules live in `rsauth-core`. Adapters (`rsauth-crypto`, `rsauth-postgres`, `rsauth-https`, `rsauth-microsoft`, `rsauth-oidc`, `rsauth-opaque`, `rsauth-smtp`, `rsauth-axum`) implement ports or translate HTTP; no domain logic in repositories or handlers.
- Sign-in methods stay isolated: a method that `AUTH_METHODS` does not enable gets no service object, no routes, and no token checks, and code shared by every method never calls into a method's service. Keep tests that seal a disabled method's ports passing (`crates/rsauth-core/src/services/auth/tests.rs`).
- `rsauth-core` must not depend on `axum`, `http`, `sqlx`, `utoipa`, `ts-rs`, `argon2`, or any other rsauth crate; the other crates follow the table in the design (`make boundaries`).
- The `rsauth` facade is the only supported Rust surface and the composition root: it wires the adapters into the core services. Applications and `examples/server` use the facade, never the inner crates.
- Services fail with `AuthError` variants that carry human-readable messages and stable codes. Only `Internal` uses a dotted key (`AuthError::internal("rsauth.users.insert.failed", error)`). Each variant's HTTP status (a plain number, `AuthError::status`) and client-safe message (`public_message`) live in the core so every framework answers alike; axum responses (`HttpError`, headers, body) live in `rsauth-axum`.
- Functions first: every operation is reachable through the services and the core's request helpers without axum. Anything security-relevant that an HTTP adapter needs (token parsing, proxy handling, status codes) goes into the core on plain types, never only into `rsauth-axum`. The facade's default features stay free of HTTP crates.
- Compatibility: no backward compatibility until after the first release past `1.0.0`. Remove old protocols, formats, aliases, deprecated APIs, migration shims, and default trait methods kept for old implementers instead of carrying them; never add new ones. Public enums that may grow are `#[non_exhaustive]`; configuration and inputs use builders or constructors. See "Upgrades and Compatibility" in the design.
- Migrations: every table lives in the `auth` schema; use `text` plus `CHECK` instead of enum types; before 1.0 the history may be squashed into one baseline when the owner asks; after 1.0 a migration is append-only once a release tag includes it and breaking schema changes ship as expand, then contract.
- Versions: everything stays at its current version (`0.1.0`) until the owner asks for a new one; then follow the `version-bump` skill. Until `1.0.0` a breaking change does not bump the version by itself; from `1.0.0` on, versions follow semver.
- Releases: record every change under "Unreleased" in `CHANGELOG.md`, with upgrade notes for anything an application must do.
- Never log passwords, tokens, or hashes. Log with `tracing` macros and `rsauth.*` dotted keys; no `println!` / `eprintln!` / `dbg!` (Clippy denies them). Library crates never install a subscriber.
- Dependency versions match the RustInit template (`axum` 0.8.9, `sqlx` 0.9.1, `utoipa` 6.0.0, `utoipa-axum` 0.3.0, `ts-rs` 12.0.1, `tokio` 1.48) so applications compile one copy of each crate. Crates enable only the features they use; the application picks the sqlx TLS backend. No `reqwest`: the only outbound HTTP calls are `rsauth-microsoft`'s fetch of the tenant's signing keys and `rsauth-oidc`'s fetch of the provider's discovery document and keys, both through `rsauth-https`, with hyper and rustls on the aws-lc-rs provider with `prefer-post-quantum` (`X25519MLKEM768` first), given to the client config explicitly, never installed process-wide (`make boundaries` keeps HTTP clients out of every crate but `rsauth-https`, and aws-lc out of the core and the vault).
- After changing a contract struct, run `make contracts` and update the Zod schema in `packages/contracts/ts/index.ts` (it must `satisfies` the generated type). Internal TypeScript imports use the `#generated/*` subpath import, never `./` or `../`.
- Rust uses `crate::` paths (no `super::` outside test modules), barrels in `lib.rs` and `mod.rs`, and no glob imports outside tests.
- No em-dashes in docs, code comments, or commit messages.

## Where to Look

- Design spec: [docs/design/rsauth.md](./docs/design/rsauth.md)
- Integration guide for applications (keep it in step with the facade and the package): [docs/integration.md](./docs/integration.md)
- Architecture and storage decisions: [docs/adr/001-architecture.md](./docs/adr/001-architecture.md)
- Functions first, axum opt-in, and the rename from RustAuth: [docs/adr/004-functions-first.md](./docs/adr/004-functions-first.md)
- Brute-force protection and the (deferred) upgrade policy: [docs/adr/002-lockout-and-upgrades.md](./docs/adr/002-lockout-and-upgrades.md)
- Sign-in methods and Microsoft sign-in: [docs/adr/003-sign-in-methods.md](./docs/adr/003-sign-in-methods.md)
- OpenID Connect sign-in: [docs/adr/005-openid-connect.md](./docs/adr/005-openid-connect.md)
- End-to-end encryption key vault (`AUTH_VAULT`, `rsauth-vault`): [docs/adr/007-e2ee-vault.md](./docs/adr/007-e2ee-vault.md)
- Two-factor authentication (`AUTH_MFA`, TOTP, recovery codes, step-up): [docs/adr/008-two-factor-authentication.md](./docs/adr/008-two-factor-authentication.md)
- Security keys and passkeys as a second factor (`AUTH_MFA_WEBAUTHN`, `rsauth-webauthn`): [docs/adr/009-security-keys.md](./docs/adr/009-security-keys.md)
- Security keys and passkeys as vault slots (WebAuthn PRF, `rsauth_vault::prf`): [docs/adr/012-vault-security-keys.md](./docs/adr/012-vault-security-keys.md)
- OPAQUE password authentication, the only password protocol (`AUTH_OPAQUE_SETUP`, `rsauth-opaque`): [docs/adr/011-opaque-password-authentication.md](./docs/adr/011-opaque-password-authentication.md)
- The OPAQUE password as a vault slot (export key, stale password slots, `rsauth_vault::password`): [docs/adr/016-vault-password-slots.md](./docs/adr/016-vault-password-slots.md)
- Hybrid post-quantum TLS of the outbound fetches (aws-lc-rs, `X25519MLKEM768`): [docs/adr/010-post-quantum-tls.md](./docs/adr/010-post-quantum-tls.md)
- Cryptography baseline (every primitive, its size and quantum exposure; rules for algorithm agility, symmetric first, hybrid post-quantum, audited libraries, timing; follow-ups): [docs/adr/018-crypto-baseline.md](./docs/adr/018-crypto-baseline.md)
- Built-in SMTP mailer and password recovery by email (`AUTH_SMTP_*`, `AUTH_PASSWORD_RECOVERY_URL`, `rsauth-smtp`, `RecoveryService`): [docs/adr/013-smtp-mailer.md](./docs/adr/013-smtp-mailer.md)
- Self-signup with administrator approval (`AUTH_REGISTRATION`, `AUTH_SIGNUP_*`, `SignupService`): [docs/adr/014-self-signup.md](./docs/adr/014-self-signup.md)
- Passkey sign-in and the administrator reset of second factors (`passkey` in `AUTH_METHODS`, `AUTH_MFA_ADMIN_RESET`, `PasskeyService`): [docs/adr/015-passkey-sign-in.md](./docs/adr/015-passkey-sign-in.md)
- Rotation of the OPAQUE server setup (`AUTH_OPAQUE_SETUP_PREVIOUS`, rekey grants, `rekey_start` and `rekey_finish`): [docs/adr/017-opaque-setup-rotation.md](./docs/adr/017-opaque-setup-rotation.md)
- Release contents and upgrade notes: [CHANGELOG.md](./CHANGELOG.md)
- Dependency boundaries: [boundaries.config.mjs](./boundaries.config.mjs)

## Claude Code

| Kind | Location |
| --- | --- |
| Rules | `.claude/rules/*.md`, loaded by path |
| Skills | `.claude/skills/version-bump`: where the version lives and how to change it, only when the owner asks. `.claude/skills/agent-workflows`: the owner's settings for multi-agent work (2 agents at a time, risk-based reviews, model tiers, smallest CI runners). Use it whenever you plan or run agents, reviews, or CI jobs. `.claude/skills/feature-conductor`: plan and build a feature as its conductor, keeping the plan, interfaces, and high-risk code and routing every other task to the cheapest model tier that holds the quality bar (Rust compile and lint fix loops go to Haiku). Use it whenever you plan or build a feature that spans several files or steps |

## Project Rules

| Rule | Topic |
| --- | --- |
| `rust-imports` | `crate::` paths; no `super::` outside test modules; facade re-exports by name |
| `naming` | Short names; no `From` / `Of` connectors in function names; generic names only |
| `structured-logging` | `rsauth.*` dotted keys for tracing logs and infrastructure errors; never log secrets |
| `markdown-title-case` | Title case for Markdown headings; no em-dashes |
| `postgres-column-alignment` | Column order in `CREATE TABLE`; `auth` schema conventions |
| `parallel-db-reads` | Parallel SELECTs outside transactions, bounded by a shared pool |
| `model-routing` | Free fixes first, the Rust compile and lint loop on a small model, Cargo habits that avoid rebuilds |
