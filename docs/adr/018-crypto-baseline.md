# ADR-018: Cryptography Baseline and Post-Quantum Readiness

## Status

Accepted. Follow-ups 1, 3, 4, 7, and 8 are done (see [Follow-Ups](#follow-ups)); 2, 5, 6, and 9 stay open, for the reasons given there.

## Context

RSAuth stores secrets for applications for years: password records, authenticator secrets, recovery codes, and the wraps of end-to-end encrypted vaults. It must run fast on servers, in browsers through WebAssembly, and on phones without AES instructions, and it must survive the move to post-quantum cryptography without a breaking change to stored data.

[NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), "Transition to Post-Quantum Cryptography Standards", is final (October 2026). Its tables deprecate the quantum-vulnerable public-key algorithms after 2030 and disallow them after 2035: RSA, ECDSA (112-bit classical strength and up), EdDSA, and finite-field and elliptic-curve Diffie-Hellman and MQV (Sections 4.1.1 and 4.1.2, Tables 2 and 4). It expects no transition away from the approved symmetric algorithms and hash functions with enough strength (Sections 2.1.3 and 4.1.3), but SHA-1 is deprecated and disallowed in validated modules after 2030 (Table 8). It allows hybrid key establishment through the composite technique of SP 800-56C with SP 800-227's combiners, and composite signatures that verify every component, as temporary measures (Section 3.2). The replacements it names are ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), a FALCON-based signature standard in development, and HQC as a second KEM.

The state of the libraries and drafts RSAuth would use, as of this decision:

- **TLS.** rustls on its aws-lc-rs provider offers the hybrid group `X25519MLKEM768` and lists it first with `prefer-post-quantum` ([ADR-010](./010-post-quantum-tls.md)); rustls 0.23.44 and later also verify ML-DSA certificates by default, though the Web PKI issues none yet. aws-lc-rs has ML-DSA under its `pqdsa` API and carries a FIPS 140-3 validated module with ML-KEM.
- **Hybrid KEM.** [X-Wing](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/) (X25519 plus ML-KEM-768) is a CFRG draft, at revision 11 in September 2026.
- **Hybrid aPAKE.** OPAQUE (RFC 9807) has no known efficient post-quantum OPRF. [draft-vos-cfrg-pqpake](https://datatracker.ietf.org/doc/draft-vos-cfrg-pqpake/) (revision 02, July 2026, informational, discussed in CFRG) defines CPaceOQUAKE+, a hybrid aPAKE of CPace and a post-quantum stage on X-Wing and ML-KEM-1024. It notes that a quantum attacker who records a classical PAKE transcript can attack the password itself offline. It is not standardized and has no audited Rust implementation.
- **Signatures in tokens and authenticators.** ML-DSA for JOSE and COSE is a draft ([draft-ietf-cose-dilithium](https://datatracker.ietf.org/doc/draft-ietf-cose-dilithium/)); IANA registered temporary COSE ids ML-DSA-44 `-48`, ML-DSA-65 `-49`, and ML-DSA-87 `-50` ([announcement](https://lists.w3.org/Archives/Public/public-webauthn/2025Apr/0127.html)), and [draft-vitap-ml-dsa-webauthn](https://datatracker.ietf.org/doc/draft-vitap-ml-dsa-webauthn/) brings them to WebAuthn. Identity providers and authenticators do not ship them yet.

Issue #13 asked for an inventory of every primitive, an agility rule, and a written path to hybrid post-quantum for each public-key use. The inventory below is read from the code and the Cargo manifests, not from earlier documents.

## Inventory

"Safe" means the use has at least 128-bit security against known quantum attacks (Grover halves the strength of a 256-bit key or digest at most) or is checked live, so a recording does not help a future quantum attacker. "Harvest" means a recorded exchange could be attacked later.

### Symmetric, Hashes, and Randomness

| Use | Algorithm and size | Where | Quantum | Path |
| --- | --- | --- | --- | --- |
| Session, setup, enrollment, signup, challenge, and ceremony tokens | 256 bits from the OS (`getrandom`), base64url; SHA-256 at rest, looked up by hash | `rsauth-crypto` (`RandomTokens`), core | Safe | None |
| Email sign-in and recovery codes and links | Codes of 8 Crockford characters (40 bits), links of 256 bits; HMAC-SHA256 under `AUTH_EMAIL_SECRET` (at least 32 bytes), `AUTH_EMAIL_SECRET_PREVIOUS` during a rotation | `rsauth-crypto` (`HmacHasher`), core email service | Safe (online guessing is bounded by five tries and 15 minutes) | None |
| Authenticator (TOTP) secrets at rest | XChaCha20-Poly1305, 256-bit `AUTH_MFA_KEY`, random 192-bit nonce, the account id as associated data | `rsauth-crypto` (`MfaCipher`), core | Safe | A version byte and key id in front of every sealed secret (follow-up 1, done) |
| TOTP codes | HMAC-SHA1 (RFC 6238), 160-bit secrets, 6 digits, 30-second steps | core (`totp`), `rsauth-crypto` | Safe (HMAC-SHA1 has no known weakness; codes are checked live) | SHA-1 leaves validated modules after 2030: offer `SHA256` TOTP where apps support it (follow-up 2) |
| Recovery codes | 50-bit codes, HMAC-SHA256 under a key derived from `AUTH_MFA_KEY` (`HMAC(key, "rsauth.mfa.recovery")`) | core MFA service | Safe | None |
| Passkey user handles | HMAC-SHA256 of the account id under a key derived from `AUTH_MFA_KEY` | core | Safe | None |
| Vault data key and record encryption | XChaCha20-Poly1305, 256-bit data key, random 192-bit nonce, framed associated data (label, key id, kind, id); output starts with an algorithm id byte | `rsauth-vault` (client) | Safe (128-bit post-quantum) | None (algorithm id since follow-up 4) |
| Vault slot wraps | XChaCha20-Poly1305 under a key from HKDF-SHA256 with a versioned info (`rsauth/vault/kek/<kind>/v1`) | `rsauth-vault` | Safe | None |
| Vault passphrase slots | Argon2id, default 64 MiB, 10 passes, 1 lane, 16-byte salt (accepted 19 to 128 MiB, 1 to 16 passes, 1 to 4 lanes), then HKDF-SHA256 | `rsauth-vault` | Safe | Raise the default with hardware; the stored `kdf_*` columns keep old slots readable |
| Vault recovery keys | 256 random bits plus a 16-bit SHA-256 checksum, Crockford base32; HKDF-SHA256 to the wrap key | `rsauth-vault` | Safe | None |
| Vault security key slots | WebAuthn PRF (the authenticator's `hmac-secret`, HMAC-SHA256), 32-byte output, HKDF-SHA256 with the slot's 16 to 64-byte salt | `rsauth-vault::prf`, the authenticator | Safe (symmetric; the credential's signature plays no part) | None |
| Vault password slots | HKDF-SHA256 of OPAQUE's 64-byte export key with a 32-byte salt | `rsauth-vault::password` | Inherits OPAQUE's exposure (below) | Follows the hybrid aPAKE |
| Vault seal and proof of key possession | HMAC-SHA256 under HKDF(data key, `rsauth/vault/seal/v1`); proof from HKDF(data key, `rsauth/vault/proof/v1`), stored as its SHA-256 (`ShaDigest`), compared in constant time | `rsauth-vault`, `rsauth-crypto`, core | Safe | Header scheme `rsauth/v1` in `auth.vaults.scheme` (follow-up 3, done) |
| OPAQUE client key stretching | Argon2id, 64 MiB, 3 passes, 4 lanes, fixed salt (the OPRF output is already unique per record), the parameters of `@serenity-kit/opaque` | `rsauth-opaque` (`Stretch`) and the browser package | Safe | Fixed by the suite: a change is a new suite |

### Public Key

| Use | Algorithm and size | Where | Quantum | Path |
| --- | --- | --- | --- | --- |
| Outbound TLS of the Microsoft and OpenID Connect fetches | rustls on aws-lc-rs, `X25519MLKEM768` first, then `X25519`, `P-256`, `P-384`; TLS 1.2 allowed | `rsauth-https` | Hybrid where the server offers it; classical fallback and TLS 1.2 are harvestable | Drop the classical fallback and TLS 1.2 by 2035 (follow-up 6) |
| SMTP TLS | lettre on rustls, aws-lc-rs with `prefer-post-quantum` unless the application installed a process default provider, which lettre then uses | `rsauth-smtp` | Hybrid on the library's provider; classical if the application's default is `ring` | Document it in the integration guide (follow-up 5) |
| Inbound TLS, Postgres TLS | The application's reverse proxy and its sqlx TLS backend | Outside the library | The operator's | The integration guide asks for `X25519MLKEM768` at the proxy and `tls-rustls-aws-lc-rs` for sqlx |
| Microsoft ID tokens | RS256 only (RSASSA-PKCS1-v1_5, SHA-256), 2048 to 8192-bit keys, on `ring` | `rsauth-microsoft` | Vulnerable signature, checked live | Outside our control: Microsoft decides; add the ML-DSA JOSE algorithm when Entra ID signs with it |
| OpenID Connect ID tokens | Allow list from RS256, RS384, RS512, PS256, PS384, PS512 (2048 to 8192 bits), ES256, ES384, EdDSA (Ed25519); default RS256 and ES256; never `none` or HMAC; on `ring` | `rsauth-oidc` | Vulnerable signatures, checked live | The provider decides: add ML-DSA (and composite ML-DSA) once the JOSE registration is final and providers sign with it |
| WebAuthn second factors and passkeys | COSE ES256 (`-7`), EdDSA (`-8`), RS256 (`-257`, at least 2048 bits) on `ring`; attestation `none` and `packed`, not trusted | `rsauth-webauthn`, core | Vulnerable signatures, checked live; stored public keys are public | Accept ML-DSA (`-48`, `-49`, `-50`) when authenticators ship it, on a library that offers it (aws-lc-rs) |
| OPAQUE | Suite `opaque-v1`: ristretto255 OPRF, 3DH on ristretto255 with SHA-512 | `rsauth-opaque` on `opaque-ke` 4, `@serenity-kit/opaque` in browsers | Classical; a recorded transcript lets a quantum attacker attack the password offline | Only inside hybrid TLS now; a second, hybrid suite later (below) |
| JWT access tokens | Not built (design "Later") | | | EdDSA first with an ML-DSA or composite path designed in, under a `kid` and `alg` |

## Decision

The rules below are the cryptography baseline. New code follows them, reviews check them, and the design spec's [Security Notes](../design/rsauth.md#security-notes) link here.

1. **Algorithm agility.** Every stored or long-lived cryptographic format carries a scheme, version, or algorithm id, and code refuses ids it does not know, so a stronger algorithm can be added beside the old one and records move one at a time. Short-lived values (states, challenges, and token hashes that expire within hours or days) may rely on their expiry instead. Until the first release past `1.0.0` the project keeps no backward compatibility, so a format may still change outright; the ids must be in place before compatibility starts, which is why the agility follow-ups below belong before `1.0.0`.
2. **Symmetric first.** 256-bit keys; XChaCha20-Poly1305 for AEAD (a 192-bit random nonce has no practical collision limit, and ChaCha20 is fast and constant-time in WebAssembly and on phones without AES instructions); HKDF-SHA256 (or SHA-512) for derivation, with versioned info labels; Argon2id for passwords and passphrases; HMAC-SHA256 for keyed hashes; SHA-256 for unkeyed digests of high-entropy values. No new RSA. No AES-GCM with random nonces under long-lived keys. SHA-1 only inside HMAC where an external standard requires it (TOTP).
3. **Public key only where unavoidable.** TLS, identity provider tokens, authenticators, and the aPAKE. Each has a written path to hybrid or post-quantum in the inventory above.
4. **Hybrid during the transition.** A classical algorithm combined with ML-KEM or ML-DSA (or a hybrid such as X-Wing), never pure post-quantum alone, until NIST and the IETF treat the pure algorithms as the safer default.
5. **Audited, maintained libraries only.** RustCrypto (`chacha20poly1305`, `hkdf`, `hmac`, `sha1`, `sha2`, `argon2`), `ring` and `aws-lc-rs`, rustls, `opaque-ke`. No home-made primitives. Small helpers that compose them (framing of associated data, constant-time comparison of fixed-length hashes) stay few, tested, and documented.
6. **Timing.** Everything quantum-vulnerable that the library controls has a hybrid option before 2030 and has its classical-only mode off by default before 2035. Where a provider or authenticator decides the algorithm (ID tokens, WebAuthn), the library accepts the post-quantum algorithm within one release of it being registered and offered, and keeps classical ones while providers need them.

### OPAQUE

OPAQUE is the one place where a classical algorithm protects a long-lived secret against recording: a quantum attacker with a transcript can recover the OPRF key's output for that record and test passwords offline, each guess costing one Argon2id run. Until a hybrid aPAKE exists:

- Password sign-in runs only behind TLS that offers `X25519MLKEM768`; the integration guide keeps asking for it at the proxy.
- `auth.opaque_credentials.suite` already names the suite, and the client and server refuse a suite they do not run. A hybrid suite (CPaceOQUAKE+ or its successor, once a CFRG specification is final and an audited Rust and browser implementation exists) comes as a second suite beside `opaque-v1`, and accounts move at their next sign-in, when the client has the password, like the setup rotation of [ADR-017](./017-opaque-setup-rotation.md).
- Vault password slots move with it: a new suite gives a new export key, and the client rewraps the slot as after a password change ([ADR-016](./016-vault-password-slots.md)).

### Verification of the Rules in the Code

| Rule | Holds | Exceptions found |
| --- | --- | --- |
| Agility | Vault slots (`scheme` `rsauth/v1`, `kdf_alg` `argon2id`, versioned HKDF infos and associated data labels; unknown schemes refused); OPAQUE records (`suite`, `CHECK`); passkeys (the stored COSE key carries its `alg`); OpenID Connect (an explicit allow list); since the follow-ups also TOTP secrets (version and key id), the vault header (`scheme`), record encryption (algorithm id byte), and the OPAQUE setup (`opaque-v1:` prefix) | Recovery code hashes carry no algorithm id, accepted because a new algorithm can only come with new codes, which the user generates anyway |
| Symmetric first | Every symmetric use above; no AES, no RSA of our own | TOTP's HMAC-SHA1, required by RFC 6238 and the apps (follow-up 2) |
| Public key only where unavoidable | TLS, ID tokens, WebAuthn, OPAQUE only | None |
| Hybrid | Outbound TLS and SMTP on the library's provider | SMTP on an application's default provider; classical fallback and TLS 1.2 in the fetches (follow-ups 5, 6) |
| Audited libraries | All primitives from the crates above; WebAuthn parses CBOR, COSE, and DER itself but verifies with `ring`; the core's constant-time comparisons go through one helper on `subtle` (`rsauth_core::values::same`, follow-up 8) | None |
| Timing | Hybrid TLS since ADR-010 | OPAQUE has no hybrid option yet, and none can exist before a standard; tracked under OPAQUE above |

### Follow-Ups

Gaps found by the inventory, to fix in their own changes (none is fixed by this decision itself; the note after each says what came of it):

1. **TOTP secrets carry no format version or key id.** `auth.totp_factors.secret` is the nonce and ciphertext only, and a rotation tries `AUTH_MFA_KEY` and then `AUTH_MFA_KEY_PREVIOUS`. Add a one-byte version (or a column) to every sealed secret, so another AEAD or a key id can be added without a guess. Before `1.0.0` this changes the format outright, with no reader for unprefixed values. **Done:** every stored secret is `version (1) || key id (8 bytes, the start of HMAC-SHA256(key, "rsauth.mfa.key-id")) || nonce || ciphertext`, with the header in the associated data; the server picks the key by its id and refuses unknown versions and key ids ([ADR-008](./008-two-factor-authentication.md)).
2. **TOTP is HMAC-SHA1 only.** Safe today, but SHA-1 is disallowed in validated modules after 2030 (NIST IR 8547, Table 8). Offer `algorithm=SHA256` in the enrollment URI as an option, stored with the factor, once enough authenticator apps honour it. **Open, on purpose:** widely used authenticator apps still ignore the `algorithm` parameter and compute HMAC-SHA1 codes, so a SHA-256 secret would lock people out without warning; HMAC-SHA1 keeps its full strength inside HMAC (RFC 6238 requires it), and the 2030 date concerns validated modules, not the security of the codes. Revisit before 2030 or when the common apps honour the parameter; the versioned secret format (follow-up 1) leaves room to store the algorithm with the factor.
3. **The vault header has no scheme of its own.** `auth.vaults` stores `kid`, `verifier`, and `seal`; their derivations are versioned (`seal/v1`, `proof/v1`) but the row is not. Add a `scheme` column before `1.0.0`, so a second vault scheme can come later as an expand-only change. **Done:** `auth.vaults.scheme` (`text`, `CHECK (scheme IN ('rsauth/v1'))`, migration `20261220120000_add_crypto_ids`), required in the create and rotate bodies and returned with the vault; the server refuses other schemes, and the client library refuses a header of a scheme it does not know (`UnknownVaultScheme`) before it opens a slot ([ADR-007](./007-e2ee-vault.md)).
4. **Record encryption returns no algorithm id.** `Keys::encrypt` and `seal_record` return the nonce and ciphertext; the application's label carries its version only in the associated data. Document that applications store their label's version with each record, or offer an envelope that writes the scheme in front. **Done:** `Keys::encrypt` and `Keys::seal_record` return one value, an algorithm id byte (`RECORD_ALGORITHM`, 1 for XChaCha20-Poly1305), the nonce, and the ciphertext; `decrypt` and `open_record` refuse other ids (`UnknownAlgorithm`), and the id is part of the associated data, so it cannot be swapped without failing authentication.
5. **SMTP follows an installed default provider.** An application that installs `ring` as its process default gets classical key exchange to the mail server. Say so in the integration guide's TLS section, with the advice to install aws-lc-rs with `prefer-post-quantum` or none. **Open, on purpose:** the provider is the application's choice, and lettre takes the process default when one is installed, so the library cannot force hybrid key exchange without overriding an application's TLS policy; what remains is the note in the guide, which belongs with the SMTP documentation rather than these format changes.
6. **Classical fallback in outbound TLS.** Plan an option (and later a default, before 2035) that refuses servers without a hybrid group and TLS 1.2. **Open, on purpose:** Microsoft Entra ID and many OpenID Connect providers do not offer `X25519MLKEM768` yet, so refusing the classical groups or TLS 1.2 now would break sign-in; the fetches carry only public keys and discovery documents, which a recording does not turn into a secret. Revisit as providers move, and before 2035.
7. **The OPAQUE setup value names no suite.** `AUTH_OPAQUE_SETUP` is the bare 128-byte `opaque-v1` setup. A second suite needs a setup of its own: either a prefixed value or a variable per suite, decided with the hybrid suite. **Done:** the value is `<suite>:<base64url>` (`opaque-v1:...`, as `generate_setup` writes it); a value without a suite is a configuration error, and the server refuses at startup a current or previous setup of another suite than it runs (`rsauth.opaque.suite-mismatch`, [ADR-011](./011-opaque-password-authentication.md)).
8. **One constant-time helper.** Replace the two hand-written comparisons with one shared, tested helper (or `subtle`, which the core's dependency rules allow), and use it for TOTP codes too, as the security notes promise. **Done:** `rsauth_core::values::same` on `subtle` serves token and code hashes, vault proofs, and passkey user handles; TOTP checks compute and compare every step of the window with it (`totp::find`); the vault client's data key compares in constant time too.

9. **The vault `scheme` is not bound into slot seals.** The header's `scheme` is checked before any slot opens, but the slot wraps and the proof do not include it in their associated data. **Open, on purpose:** the slots carry their own `scheme`, and a second vault scheme needs new derivations anyway; bind it then.

## Consequences

### Positive

- One written baseline that reviews and new features can check against, with every primitive, its size, and its place listed from the code.
- Almost all of RSAuth is symmetric and already quantum-safe; the remaining public-key uses each have a named path, and the one harvestable classical secret (OPAQUE transcripts) is covered by hybrid TLS until a hybrid aPAKE exists.
- Agility gaps are known before `1.0.0`, while formats may still change without a compatibility path, so a second algorithm after `1.0.0` can ship as an expand-only change.

### Negative

- The baseline commits the project to follow-up work and to revisiting this record as drafts become standards (X-Wing, pqpake, ML-DSA for JOSE and COSE).
- Password sign-in's quantum safety depends on the operator's TLS until a hybrid aPAKE ships, which the library cannot enforce.

### Neutral

- Identity provider and authenticator signatures stay classical until the providers move; they are checked live, so this is a 2035 compliance question rather than a harvest risk.
- No code, schema, or configuration changes with this decision; the follow-ups made them later.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| Pure post-quantum algorithms now (ML-KEM alone, ML-DSA alone) | Younger algorithms and implementations; hybrid keeps classical security if one falls, as NIST IR 8547 Section 3.2 allows |
| Replace OPAQUE with a post-quantum aPAKE now | No standard and no audited implementation; the drafts still change, and moving users twice costs more than waiting behind hybrid TLS |
| AES-256-GCM instead of XChaCha20-Poly1305 | Slow and not constant-time without AES instructions (WebAssembly, many phones), and random 96-bit nonces limit messages per key |
| A per-field algorithm id on every hash, including short-lived ones | Adds format surface with no gain: those values expire before a change would need them |
| Leave the baseline in the issue | Issues close; an ADR is where decisions and their reasons stay |

## References

- Issue #13 (cryptography baseline and post-quantum readiness)
- [NIST IR 8547, Transition to Post-Quantum Cryptography Standards (final, October 2026)](https://csrc.nist.gov/pubs/ir/8547/final), [PDF](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf), [summary of the final version](https://postquantum.com/security-pqc/nist-ir-8547-final/)
- [FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final)
- [draft-connolly-cfrg-xwing-kem (X-Wing)](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/)
- [draft-vos-cfrg-pqpake (hybrid post-quantum PAKE, CPaceOQUAKE+)](https://datatracker.ietf.org/doc/draft-vos-cfrg-pqpake/)
- [draft-ietf-cose-dilithium (ML-DSA for JOSE and COSE)](https://datatracker.ietf.org/doc/draft-ietf-cose-dilithium/), [temporary COSE ids for ML-DSA](https://lists.w3.org/Archives/Public/public-webauthn/2025Apr/0127.html), [draft-vitap-ml-dsa-webauthn](https://datatracker.ietf.org/doc/draft-vitap-ml-dsa-webauthn/)
- [rustls post-quantum support](https://docs.rs/rustls-post-quantum), [rustls 0.23.44 with ML-DSA certificates by default](https://phoronix.com/news/Rustls-0.23.44-Released)
- [RFC 9807 (OPAQUE)](https://www.rfc-editor.org/rfc/rfc9807.html), [RFC 6238 (TOTP)](https://www.rfc-editor.org/rfc/rfc6238.html)
- [ADR-007](./007-e2ee-vault.md), [ADR-008](./008-two-factor-authentication.md), [ADR-009](./009-security-keys.md), [ADR-010](./010-post-quantum-tls.md), [ADR-011](./011-opaque-password-authentication.md), [ADR-012](./012-vault-security-keys.md), [ADR-013](./013-smtp-mailer.md), [ADR-016](./016-vault-password-slots.md), [ADR-017](./017-opaque-setup-rotation.md)
