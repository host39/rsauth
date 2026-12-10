// Dependency boundaries between workspace crates, checked by `make boundaries`
// (scripts/boundaries.mjs). Cargo already limits a crate to what its Cargo.toml lists; these
// rules stop the wrong entries from being added there. The table in docs/design/rsauth.md
// ("Repository Layout") is the source for these rules.
//
// `from` is a crate name; `to` lists crates it must not depend on directly (normal or build
// dependencies; dev-dependencies are only compiled for tests and are not checked).

/** Crates that ship in the library (everything except the example application). */
const LIBRARY_CRATES = [
  "rsauth",
  "rsauth-axum",
  "rsauth-contracts",
  "rsauth-core",
  "rsauth-crypto",
  "rsauth-microsoft",
  "rsauth-oidc",
  "rsauth-postgres",
  "rsauth-vault",
  "rsauth-webauthn",
];

/** The adapters that fetch an identity provider's signing keys, the only outbound requests. */
const KEY_FETCHERS = ["rsauth-microsoft", "rsauth-oidc"];

/** HTTP client crates. Only the key fetchers make outbound requests (provider signing keys). */
const HTTP_CLIENTS = ["hyper-rustls", "hyper-util", "reqwest", "rustls-native-certs"];

/** @type {{ forbidden: { name: string, severity: "error" | "warn", comment: string, from: string, to: string[] }[] }} */
export default {
  forbidden: [
    {
      name: "core-is-pure",
      severity: "error",
      comment:
        "rsauth-core is the domain: no HTTP, database, OpenAPI, TypeScript, or hashing crates, and no other rsauth crate",
      from: "rsauth-core",
      to: [
        "rsauth",
        "rsauth-axum",
        "rsauth-contracts",
        "rsauth-crypto",
        "rsauth-microsoft",
        "rsauth-oidc",
        "rsauth-postgres",
        "rsauth-webauthn",
        "argon2",
        "aws-lc-rs",
        "aws-lc-sys",
        "axum",
        "chacha20poly1305",
        "hmac",
        "http",
        "hyper",
        "ring",
        "rustls",
        "sha1",
        "sha2",
        "sqlx",
        "tower",
        "tower-http",
        "tracing-subscriber",
        "ts-rs",
        "utoipa",
        "utoipa-axum",
      ],
    },
    {
      name: "vault-is-pure",
      severity: "error",
      comment:
        "rsauth-vault is the client side of the vault: pure cryptography for native and WebAssembly clients, no HTTP, database, OpenAPI, or other rsauth crates",
      from: "rsauth-vault",
      to: [
        "rsauth",
        "rsauth-axum",
        "rsauth-contracts",
        "rsauth-core",
        "rsauth-crypto",
        "rsauth-microsoft",
        "rsauth-oidc",
        "rsauth-postgres",
        "aws-lc-rs",
        "aws-lc-sys",
        "axum",
        "http",
        "hyper",
        "reqwest",
        "ring",
        "rustls",
        "sqlx",
        "tokio",
        "utoipa",
      ],
    },
    {
      name: "vault-wasm-is-thin",
      severity: "error",
      comment:
        "rsauth-vault-wasm only binds rsauth-vault for @rsauth/vault: no other rsauth crate, HTTP, database, or OpenAPI crates",
      from: "rsauth-vault-wasm",
      to: [
        "rsauth",
        "rsauth-axum",
        "rsauth-contracts",
        "rsauth-core",
        "rsauth-crypto",
        "rsauth-microsoft",
        "rsauth-oidc",
        "rsauth-postgres",
        "aws-lc-rs",
        "aws-lc-sys",
        "axum",
        "http",
        "hyper",
        "reqwest",
        "ring",
        "rustls",
        "sqlx",
        "tokio",
        "utoipa",
      ],
    },
    {
      name: "crypto-no-infrastructure",
      severity: "error",
      comment: "rsauth-crypto implements core ports only: no HTTP or database crates",
      from: "rsauth-crypto",
      to: ["rsauth-axum", "rsauth-postgres", "axum", "sqlx"],
    },
    {
      name: "microsoft-no-infrastructure",
      severity: "error",
      comment:
        "rsauth-microsoft implements the core identity verifier only: no database, HTTP framework, or other adapter crates",
      from: "rsauth-microsoft",
      to: [
        "rsauth-axum",
        "rsauth-crypto",
        "rsauth-oidc",
        "rsauth-postgres",
        "axum",
        "sqlx",
        "argon2",
      ],
    },
    {
      name: "oidc-no-infrastructure",
      severity: "error",
      comment:
        "rsauth-oidc implements the core identity verifier only: no database, HTTP framework, or other adapter crates",
      from: "rsauth-oidc",
      to: [
        "rsauth-axum",
        "rsauth-crypto",
        "rsauth-microsoft",
        "rsauth-postgres",
        "axum",
        "sqlx",
        "argon2",
      ],
    },
    {
      name: "webauthn-no-infrastructure",
      severity: "error",
      comment:
        "rsauth-webauthn implements the core passkey verifier only: pure checks on bytes, no database, HTTP, OpenAPI, or other adapter crates",
      from: "rsauth-webauthn",
      to: [
        "rsauth",
        "rsauth-axum",
        "rsauth-contracts",
        "rsauth-crypto",
        "rsauth-microsoft",
        "rsauth-oidc",
        "rsauth-postgres",
        "rsauth-vault",
        "axum",
        "http",
        "hyper",
        "reqwest",
        "rustls",
        "sqlx",
        "tokio",
        "utoipa",
      ],
    },
    {
      name: "postgres-no-http",
      severity: "error",
      comment: "rsauth-postgres implements core ports only: no HTTP, OpenAPI, or crypto crates",
      from: "rsauth-postgres",
      to: [
        "rsauth-axum",
        "rsauth-crypto",
        "rsauth-microsoft",
        "rsauth-oidc",
        "rsauth-webauthn",
        "axum",
        "utoipa",
      ],
    },
    {
      name: "contracts-transport-only",
      severity: "error",
      comment: "rsauth-contracts holds DTOs only: no database or HTTP framework crates",
      from: "rsauth-contracts",
      to: ["rsauth-postgres", "axum", "sqlx"],
    },
    {
      name: "axum-talks-to-core",
      severity: "error",
      comment:
        "rsauth-axum talks to core services only; the facade wires the storage and crypto adapters",
      from: "rsauth-axum",
      to: [
        "rsauth-crypto",
        "rsauth-microsoft",
        "rsauth-oidc",
        "rsauth-postgres",
        "rsauth-webauthn",
        "sqlx",
      ],
    },
    {
      name: "example-uses-facade",
      severity: "error",
      comment:
        "examples/server shows the supported integration: the rsauth facade, never the inner crates",
      from: "example-server",
      to: [
        "rsauth-axum",
        "rsauth-contracts",
        "rsauth-core",
        "rsauth-crypto",
        "rsauth-microsoft",
        "rsauth-oidc",
        "rsauth-postgres",
        "rsauth-webauthn",
      ],
    },
    ...LIBRARY_CRATES.filter((from) => !KEY_FETCHERS.includes(from)).map((from) => ({
      name: "no-outbound-http",
      severity: "error",
      comment:
        "only rsauth-microsoft and rsauth-oidc make outbound HTTP calls (provider signing keys); everything else stays client-free",
      from,
      to: HTTP_CLIENTS,
    })),
    ...KEY_FETCHERS.map((from) => ({
      name: "fetch-reqwest-free",
      severity: "error",
      comment:
        "the key fetch uses hyper and rustls (aws-lc-rs provider, hybrid post-quantum key exchange); keep it reqwest-free",
      from,
      to: ["reqwest"],
    })),
  ],
};
