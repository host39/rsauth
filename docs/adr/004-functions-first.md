# ADR-004: Functions First, Axum Opt-In, and the Name RSAuth

## Status

Accepted. Amends [ADR-001](./001-architecture.md): the facade's default features and where HTTP status codes are decided.

## Context

v0.1 shipped as `rustauth` in the repository `lib-rustauth`. Its business logic already lived in a crate without HTTP (`rustauth-core`), and the axum adapter was an optional Cargo feature, so an application could leave axum out. In practice axum was still the expected way in:

- The facade's default features included `axum`, so an application that added the crate without choosing features compiled axum, tower, and utoipa.
- The README, the design, and the integration guide only showed an axum application.
- Request handling that is security code rather than business logic lived only in the axum crate: reading the bearer token, resolving the client address behind trusted proxies, and mapping `AuthError` to a status code and a message safe to show. An application on another framework had to write its own copies.

Today one application uses the library, but later ones may use another HTTP framework, gRPC, a desktop shell, or no server at all. The cost of changing the library's shape grows with every application that adopts it, so the shape is settled now.

The repository was also renamed to `rsauth`, dropping the `lib-` prefix and shortening the name.

## Decision

### Functions First

- The product is the set of services: `AuthService` and `AdminService` hold every operation (register, sign in, verify, sign out, sessions, password, account administration, purge), reached through the facade (`auth.service()`, `auth.admin()`). Applications on any framework call them directly.
- The request helpers move into the core and take plain strings and addresses: `bearer` reads the token of an `Authorization` header value, and `client_ip` resolves the client address from the peer address, the `X-Forwarded-For` values, and the trusted proxies. Every application, with or without axum, applies the same rules.
- `AuthError` gives its HTTP status code as a plain number (`status`) and a message safe to show clients (`public_message`). The core still depends on no HTTP crate; the numbers are part of the library's contract, so every adapter answers the same way.
- The facade's default features are `postgres` only. The Microsoft sign-in verifier ([ADR-003](./003-sign-in-methods.md)), which brings an HTTPS client, is the opt-in `microsoft` feature like the axum adapter. The axum adapter (routes, guard layer, extractors, `HttpError`) stays in the library as the opt-in `axum` feature, so axum applications share one tested implementation of the routes and of the HTTP contract that `@rsauth/contracts` describes.

### The Name RSAuth

Everything that carried the old name follows the repository: the crates (`rsauth`, `rsauth-core`, and so on), the facade type (`RsAuth`), the npm package (`@rsauth/contracts`), log and error keys (`rsauth.*`), and OpenAPI schema names, tags, and operation ids. It happens before a second application adopts the library, while the cost is one application's upgrade.

In prose, package descriptions, and the brand kit the name is written RSAuth. Identifiers keep their language's casing: the facade type stays `RsAuth` (Rust `UpperCamelCase`), and crate, package, and key names stay lowercase `rsauth`.

Kept on purpose:

- The advisory lock key stays the ASCII bytes of `rustauth`. Instances of the previous and the next release run side by side during a rolling deploy, and they must serialize on the same lock.
- The `auth` schema, its tables and migrations, and the `AUTH_*` variables do not change, so the rename needs no migration and no configuration change.
- The released v0.1.0 changelog entry keeps the names that release shipped with.
- The upgrade check still runs a seeding release from before the rename with its own package name and variables.

## Consequences

### Positive

- An application that is not on axum compiles no axum, tower, or utoipa, and gets the same token parsing, proxy handling, and error codes as the axum adapter, with nothing security-relevant to rewrite.
- Axum applications keep the ready routes and guard, and the web package keeps describing real routes.
- The name matches the repository, and nothing in the HTTP API, logs, or code says "lib".

### Negative

- Applications that relied on the default features must now ask for `axum` explicitly.
- `client_ip` changed its signature: it takes the `X-Forwarded-For` values as strings instead of an axum `HeaderMap`.
- The rename breaks every name an operator or client could see: log filters on `rustauth.*`, OpenAPI schema names and operation ids, and the npm package name. The upgrade notes list each one.
- The core now holds the status code of each error. A new error variant has to pick one there, not in the adapter.

### Neutral

- The guard, the extractors, and the routes remain axum-specific. An adapter for another framework would be a new crate beside `rsauth-axum`, built on the same core helpers.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| Remove the axum adapter and leave all HTTP to applications | Every axum application would copy about 1,800 lines of routes, guard, and error mapping, and the web package would no longer describe routes the library ships. An opt-in feature costs applications that leave it off nothing |
| Keep `axum` in the default features | Applications that never asked for axum would still compile it, which is the coupling this decision removes |
| A separate framework-free HTTP crate for the helpers | A seventh crate for three functions and two error methods; the helpers need only standard types and `IpRange`, which the core already has |
| Rename only the crates and code, keeping `rustauth.*` log keys and OpenAPI names | Leaves the old name visible forever in an `rsauth` library; with one application to upgrade, the full rename costs little more |
| Change the advisory lock key with the name | A rolling deploy would run old and new instances on different locks, so first-account registration and the last-administrator guard could race |

## References

- [ADR-001: Layered Crates and Storage in the `auth` Schema](./001-architecture.md)
- [RSAuth design spec](../design/rsauth.md)
- [Integration guide](../integration.md)
