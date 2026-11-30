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
  "rsauth-postgres",
];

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
        "rsauth-postgres",
        "argon2",
        "axum",
        "http",
        "hyper",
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
      name: "crypto-no-infrastructure",
      severity: "error",
      comment: "rsauth-crypto implements core ports only: no HTTP or database crates",
      from: "rsauth-crypto",
      to: ["rsauth-axum", "rsauth-postgres", "axum", "sqlx"],
    },
    {
      name: "postgres-no-http",
      severity: "error",
      comment: "rsauth-postgres implements core ports only: no HTTP, OpenAPI, or crypto crates",
      from: "rsauth-postgres",
      to: ["rsauth-axum", "rsauth-crypto", "axum", "utoipa"],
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
      to: ["rsauth-crypto", "rsauth-postgres", "sqlx"],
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
        "rsauth-postgres",
      ],
    },
    ...LIBRARY_CRATES.map((from) => ({
      name: "no-outbound-http",
      severity: "error",
      comment: "the library makes no outbound HTTP calls in v0.1 (keep it reqwest-free)",
      from,
      to: ["reqwest"],
    })),
  ],
};
