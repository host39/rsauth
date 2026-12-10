# ADR-010: Hybrid Post-Quantum TLS for the Outbound Fetches

## Status

Accepted

## Context

The library makes two kinds of outbound request: `rsauth-microsoft` fetches the tenant's signing keys, and `rsauth-oidc` fetches the provider's discovery document and keys. Both ran on rustls with the `ring` provider, so their key exchange was `X25519` (or an elliptic curve), which a future quantum computer could break. A recorded session can be stored now and decrypted later ("harvest now, decrypt later"). NIST IR 8547 deprecates quantum-vulnerable public-key algorithms after 2030 and disallows them after 2035.

The forces:

- **What is at stake.** The fetched documents are public keys, so today's exposure is small. The fetch is still the library's only TLS client, and a written baseline (issue #13) asks that everything quantum-vulnerable the library controls has a hybrid option well before 2030.
- **Hybrid, not pure.** During the transition the key exchange should combine a classical and a post-quantum algorithm, so a flaw in either alone does not break the session. `X25519MLKEM768` (X25519 plus ML-KEM-768, FIPS 203) is the hybrid that browsers, CDNs, OpenSSL 3.5, Go, and rustls offer.
- **ring has no ML-KEM.** rustls offers ML-KEM only through its `aws-lc-rs` provider (or an external provider crate).
- **A library must not set process-wide state.** An application may link rustls with ring for its own TLS (the RustInit template's sqlx setup does). If the library installed a default provider, or relied on one, an application with both providers compiled in could panic or silently change behavior.
- **Signatures are a different problem.** RSA, ECDSA, and Ed25519 token and authenticator signatures are checked live, when the token arrives; a recording does not help an attacker later. They move when providers and authenticators ship ML-DSA.

## Decision

- **The two fetches use rustls's aws-lc-rs provider with the `prefer-post-quantum` feature.** The provider then lists `X25519MLKEM768` first, followed by `X25519`, `P-256`, and `P-384`, so the client sends the hybrid key share in its first hello and still talks to servers without it (no extra round trip for either). TLS 1.2 stays allowed for servers that have nothing newer; it has no post-quantum key exchange.
- **The provider is passed explicitly.** Each client configuration is built with `ClientConfig::builder_with_provider`; the library never installs a process-wide provider and never calls the builders that read one. hyper-rustls gets the finished configuration and turns on no provider feature of its own.
- **Signature checks stay on ring.** The token verifiers and `rsauth-webauthn` keep `ring` for RSA, ECDSA, and Ed25519. Moving them to aws-lc-rs would be mostly a rename but brings no security gain, would split the verifiers from `rsauth-webauthn`, and widens a transport change into the code that decides who signs in. They move together when ML-DSA arrives.
- **Inbound TLS is the operator's.** The library terminates no TLS. The integration guide asks the reverse proxy to offer `X25519MLKEM768` and recommends sqlx's `tls-rustls-aws-lc-rs` backend, which stays the application's choice.
- **Tested against a local server.** Each crate's tests start a rustls server on aws-lc-rs that offers only `X25519MLKEM768`, and one that lists classical groups first (rustls servers follow the client's order), and assert that the fetch negotiates `X25519MLKEM768`.

## Consequences

### Positive

- The fetches are safe against harvest now, decrypt later with every server that offers the hybrid group (Microsoft's sign-in hosts and providers behind current CDNs or proxies), and unchanged with those that do not.
- aws-lc-rs carries a FIPS 140-3 validated module that includes ML-KEM; applications that need FIPS can turn on rustls's `fips` feature in their own build. ring has no validation and no ML-KEM.
- No global state: applications keep whatever provider they install for their own TLS.

### Negative

- Applications with the `microsoft` or `oidc` feature compile AWS-LC, a C library: their build machines and images need a C compiler, and `cmake` on some targets. A clean build takes a few seconds more (about 10 seconds on four cores here).
- Two crypto libraries in those builds (aws-lc-rs for TLS, ring for signatures and WebAuthn) until the signature checks move.
- An application whose rustls has both providers and that calls `ClientConfig::builder()` or `ServerConfig::builder()` itself must install a provider at startup (rustls panics otherwise). This was already the case with the opposite provider mix.

### Neutral

- The facade's default features (`postgres`) build no TLS client and no C, as before.
- `rsauth-vault` and `rsauth-core` stay pure Rust; `make boundaries` keeps aws-lc out of them, so the WebAssembly build is unaffected.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| Stay on ring | No ML-KEM; the fetch stays exposed to harvest now, decrypt later |
| ring for TLS plus a separate ML-KEM provider crate | Experimental, not validated, and a custom provider assembly the library would have to maintain |
| aws-lc-rs without `prefer-post-quantum` | rustls then lists the hybrid group last: servers that support it still need a retry or pick `X25519` |
| Pure ML-KEM (`MLKEM768`) | Many servers do not offer it, and hybrid keeps classical security if ML-KEM falls |
| Install aws-lc-rs as the process default | A library must not decide this for the application; it panics or changes behavior in applications that install their own |
| Move signature checks to aws-lc-rs now | No security gain for live checks; better done with `rsauth-webauthn` and ML-DSA support in one step |

## References

- Issue #13 (cryptography baseline and post-quantum readiness)
- [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final)
- [FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final)
- [draft-ietf-tls-ecdhe-mlkem (hybrid ECDHE-MLKEM key agreement for TLS 1.3)](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/)
- [rustls crypto providers](https://docs.rs/rustls/latest/rustls/crypto/struct.CryptoProvider.html)
- [ADR-003](./003-sign-in-methods.md), [ADR-005](./005-openid-connect.md), [ADR-009](./009-security-keys.md)
