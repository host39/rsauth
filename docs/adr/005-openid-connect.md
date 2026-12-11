# ADR-005: OpenID Connect Sign-In by Issuer URL

## Status

Accepted

## Context

Self-hosted deployments often run their own single sign-on portal (Authelia, Keycloak, authentik, and others) and want RsAuth applications to accept its accounts, so passwords, two-factor policy, and groups stay in one place. Hosted providers (Google, for example) have the same shape. All of them are OpenID Connect providers. The forces:

- **One adapter, many providers.** A method per product would repeat the same verifier. Standard OpenID Connect (Discovery, JWKS, ID tokens) is enough for every provider in view.
- **What the provider hands the client.** After the authorization code flow, a client holds an ID token (a signed JWT about the person, for this client) and an access token. Authelia's access tokens are opaque by default, and other providers' access tokens are meant for their own APIs: the ID token is the only thing RsAuth can verify by itself.
- **ID tokens are not bearer tokens for APIs.** They are short-lived proof of a sign-in event, addressed to the client, and a client would have to refresh them through the provider to keep using them.
- **Revocation and the session list.** Password sign-in already gives sessions that can be listed and revoked; Microsoft sign-in does not ([ADR-003](./003-sign-in-methods.md)). Applications asked for the former.
- **Functions first** ([ADR-004](./004-functions-first.md)). RsAuth stays a verifier: it does not run the redirect flow, hold client secrets, or keep browser state.
- **Method isolation.** A method that is off must not run, fetch, or verify anything.

## Decision

### The Method

- A new sign-in method `oidc` (`AUTH_METHODS`), configured by the provider's issuer URL (`AUTH_OIDC_ISSUER`) and the client id (`AUTH_OIDC_CLIENT_ID`). One provider per deployment.
- The application's front end runs the authorization code flow with PKCE (`S256`) against the provider itself, as a public client, with scopes `openid profile email` and a fresh `nonce`. It then posts `{ idToken, nonce }` to `POST /auth/oidc/session` (or calls `OidcService::sign_in`), and RsAuth answers with a normal RsAuth session token, the same shape as password sign-in.
- **Exchange once, then sessions.** RsAuth verifies the ID token once and issues a session (`methods` `{oidc}`). The session can be listed, revoked, and signed out like a password session, every other route uses the usual session bearer, and the provider's tokens never travel to the API again. Per-request verification was rejected: ID tokens are not meant as API credentials, expire within minutes to an hour, and the access tokens that are meant for that are opaque at Authelia.
- **Sessions belong to every method that issues them.** Session handling moves out of password sign-in into a shared `SessionService`, built while `password` or `oidc` is on. A session verifies only while every method it was established with is on, so turning a method off still ends its sessions, and the other method's sessions are untouched. The session routes (`/auth/logout`, `/auth/sessions`) are mounted while either method is on; administration revokes sessions while either is on.
- **Accounts by issuer and subject.** `auth.identities` links (`oidc`, issuer, `sub`) to an account, never the email or username. The first sign-in creates an account with role `user`, pending unless `AUTH_OIDC_NEW_ACCOUNTS=active`, exactly as Microsoft sign-in does. The username comes from `preferred_username` (normalised to letters, digits, and underscores, with numbered then random suffixes while taken), the display name from `name`. `POST /auth/oidc/setup` with the setup token makes the caller the first administrator, under the same lock as the other setup paths.

### Token Checks

- **Signature first.** The header's `alg` must be one of `AUTH_OIDC_ALGORITHMS` (default `RS256` and `ES256`; allowed are the RSA, RSA-PSS, ECDSA P-256 and P-384, and Ed25519 algorithms). `none` and every HMAC algorithm are refused by the configuration and again by the parser, so a public key can never be used as an HMAC secret. The key is the one the header's `kid` names, and its type, curve, and pinned `alg` must fit the algorithm. Claims are read only after the signature checks out.
- **Claims.** `iss` equals the configured issuer exactly, or one of the configured aliases (below); `aud` contains the client id; with several audiences `azp` must be present, and a present `azp` must be the client id; `exp`, `nbf`, and `iat` hold with `AUTH_OIDC_CLOCK_SKEW_SECS` (default 60); `iat` is no older than ten minutes (builder setting `max_age`), since the client exchanges the token right after the sign-in; `sub` is 1 to 255 characters.
- **Nonce.** The token's `nonce` claim must equal the nonce the client sends with it (compared in constant time). A token without a nonce is refused. This binds the exchange to a sign-in the client started; it does not protect against someone who holds both the token and the nonce (both live in the client), which the ten-minute age limit bounds. Each ID token is exchanged once in the whole deployment: `OidcService` records the SHA-256 hash of the token in `auth.oidc_exchanges` (the `ReplayRepository` port) for as long as the verifier could still accept it (`max_age` plus twice the clock skew), so a copy that leaks after the exchange mints no further session on any instance. The record is one atomic insert-if-absent (an expired record is taken over) before the session is created, so of concurrent exchanges of one token, on any instances, exactly one proceeds; an exchange that fails afterwards (a disabled account, a storage error) deletes the record again, so the token may be retried. If the record cannot be written, the exchange fails (`500`) instead of skipping the check. The purge (`AuthService::purge`) deletes ended records. (Amended after the security review: the first version kept the record in memory per instance.) A client that wants more can keep a random secret and send its hash as the nonce (the pattern of OpenID Connect Core 15.5.2) in a later release.

### Provider Metadata and Keys

- The verifier fetches `<issuer>/.well-known/openid-configuration`, requires its `issuer` to equal the configured one exactly, and fetches the key set from `jwks_uri` only when it has the issuer's origin (scheme, host, port). Providers that publish keys elsewhere (Google's issuer is `accounts.google.com`, its keys `www.googleapis.com`) need the operator to pin that URL (`AUTH_OIDC_KEYS_URL`); the discovery document must then name exactly that URL. This stops a tampered or misconfigured discovery document from pointing RsAuth at an arbitrary host.
- Fetches follow the Microsoft rules: hyper and rustls on ring, platform roots, `HTTPS_PROXY`, no redirects, at most 256 KiB per document, ten seconds per refresh; keys fresh for a day and then answering while one refresh runs behind them; an unknown `kid` refreshes at most once per five minutes with one fetch for concurrent requests, in a task a cancelled request cannot abort; stored keys used up to three days while refreshes fail. Each refresh reads the discovery document again, so a changed `jwks_uri` is picked up.
- Only `https` issuers, except `http` to the loopback host (`localhost`, `127.0.0.1`, `[::1]`) for a provider on the same machine and for tests; loopback is never reached through a proxy.
- A new crate `rsauth-oidc` holds the verifier, behind the opt-in facade feature `oidc`. The Microsoft crate is left as it is: its key cache is specific to one issuer and RSA, and sharing a crate between two adapters would have meant a third crate for little code. The Microsoft verifier can move onto the generic pieces later if they prove stable.

### Google and Hosted Domains

Amended after issue #5 (Google sign-in):

- **No `google` method.** Google is a standard provider, so it signs in through `oidc` with `AUTH_OIDC_ISSUER=https://accounts.google.com` and the pinned `AUTH_OIDC_KEYS_URL`. A dedicated method would repeat the verifier, the settings, the routes, and the identity provider value for one product, which is what this decision set out to avoid.
- **Issuer aliases.** Google's ID tokens state `iss` as `https://accounts.google.com` or `accounts.google.com`. `AUTH_OIDC_ISSUER_ALIASES` lists other `iss` values to accept (at most 4). The discovery document must still name the configured issuer exactly, and accounts are linked under the configured issuer whichever form the token used, so an alias never splits one person into two accounts.
- **Hosted domains.** `AUTH_OIDC_HOSTED_DOMAINS` lists domains the `hd` claim must name (in any letter case). Set, a token without `hd` (a consumer Google account) or with another domain is refused before any account is looked up; empty, `hd` is not read. The check is on the server, since the `hd` parameter of Google's authorization URL only preselects an account. Other providers that send `hd` work the same way; the claim name is the only Google-specific part.
- One provider per deployment still holds: a deployment that wants Google and Authelia at once waits for several providers (Later).

### Isolation

- With `oidc` off there is no `OidcService`, no verifier object, no route under `/auth/oidc`, no fetch, and sessions established with `oidc` do not verify. ID tokens are never accepted as bearer tokens in any configuration: a JWT bearer goes only to Microsoft sign-in.
- Core tests seal the OpenID Connect verifier while it is off and seal the password hasher and the Microsoft verifier while only `oidc` is on.

### Later

- **Forward-auth headers** (`Remote-User`, `Remote-Groups` from a reverse proxy in front of the application). Safe only when every request provably passed the proxy, so it needs its own threat model, the trusted proxy list, and an opt-in; not part of this decision.
- Several providers at once, provider group claims mapped to roles, RP-initiated logout, back-channel logout, and the hashed nonce above.

## Consequences

### Positive

- Any standards-compliant provider works with three settings (`AUTH_METHODS=oidc`, issuer, client id), and hosted providers such as Google can reuse the adapter.
- OpenID Connect callers get sessions they can list and revoke, and applications keep one bearer path for every request after sign-in.
- RsAuth stores no provider secrets and runs no redirect flow; the client and the provider keep that.

### Negative

- Revoking someone at the provider does not end their RsAuth sessions; disable the account in RsAuth, or keep sessions short (`AUTH_SESSION_TTL_DAYS`).
- The front end has to run the authorization code flow with PKCE and keep the nonce until the exchange.
- Changing `AUTH_OIDC_ISSUER` (even a trailing slash) changes the identity key: existing people get new accounts on their next sign-in.
- Sessions verify through shared code now; a session of a disabled method is looked up and then refused, instead of being refused unread as before.
- Rolling back to a release without `oidc` keeps OpenID Connect sessions verifying there while password sign-in is on (that release does not know their method and does not check it).

### Neutral

- One migration widens the `provider` check of `auth.identities` to allow `oidc` (expand only), and another adds `auth.oidc_exchanges` for the record of exchanged tokens (expand only).
- The upgrade harness does not seed OpenID Connect accounts yet.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| Verify the ID token on every request, like Microsoft access tokens | ID tokens are not API credentials, are short-lived, and the client would need to refresh them through the provider; no session list or revocation |
| Verify provider access tokens | Opaque at Authelia by default; others are meant for the provider's own APIs |
| RsAuth runs the authorization code flow (redirects, client secret, state cookie) | Ties the library to browser flows and an HTTP framework; against functions first |
| An `authelia` method | The same code would be duplicated for every product; Authelia is a standard provider |
| A `google` method with its own crate (issue #5) | Google is a standard provider too; issuer aliases and the hosted domain check cover what differs |
| Trust any `jwks_uri` the discovery document names | A wrong or tampered document could point key fetches at any host |
| Link accounts by email or `preferred_username` | Both can change or be reassigned at the provider; only (issuer, `sub`) is stable |
| Forward-auth headers now | Needs a separate threat model; noted under Later |
| Remember exchanged tokens in memory per instance | Behind a load balancer each instance would accept a leaked token once more; the shared table costs one insert per sign-in |
| Key the record by (issuer, `jti` or nonce, `sub`) | `jti` is optional in ID tokens and the nonce is chosen by the client; the hash of the whole token is always present and unique |

## References

- [ADR-003: Sign-In Methods Chosen at Startup, and Microsoft Sign-In](./003-sign-in-methods.md)
- [ADR-004: Functions First](./004-functions-first.md)
- [Design: Sign-In Methods](../design/rsauth.md#sign-in-methods)
- [Integration guide: OpenID Connect Sign-In](../integration.md#12-openid-connect-sign-in)
- OpenID Connect Core 1.0 (ID token validation, nonce), OpenID Connect Discovery 1.0, RFC 7636 (PKCE), RFC 8725 (JWT best current practices)
