# ADR-009: Security Keys and Passkeys as a Second Factor

## Status

Accepted (part 2 of issue #11: security keys and passkeys as a second factor and for step-up, several per account). Passkey sign-in as a method of its own (`passkey` in `AUTH_METHODS`) is part 3; it reuses the storage, the verifier, and the ceremonies recorded here.

## Context

[ADR-008](./008-two-factor-authentication.md) added two-factor authentication with authenticator app codes and recovery codes, and reserved a `webauthn` factor kind, an `auth.passkeys` table, and an adapter crate for it. Security keys (FIDO2 / U2F hardware keys) and passkeys (platform or synced credentials) resist phishing: the browser binds every answer to the site's origin, so a look-alike site cannot relay it. The same constraints as for authenticator apps apply: functions first ([ADR-004](./004-functions-first.md)), nothing runs while it is off, the core stays free of crypto crates, and existing answers stay the same.

WebAuthn needs CBOR and COSE parsing, attestation formats, and signature checks in three algorithms. The Rust options were `webauthn-rs` (complete, but on OpenSSL, which the workspace avoids so applications cross-compile and build for musl without system libraries), `passkey-rs` and smaller crates (young, or pulling in their own HTTP and serialization stacks), and checks written for this crate on `ring`, which the workspace already uses through rustls.

## Decision

### Turning It On

- `AUTH_MFA_WEBAUTHN=true` (with `AUTH_MFA=true`) turns security keys on as a second factor. It needs `AUTH_WEBAUTHN_RP_ID` (the relying party id: a lowercase domain with at least one dot, or `localhost`; not an IP address) and `AUTH_WEBAUTHN_ORIGINS` (comma-separated, at most 16: `https://` origins on the relying party id or a subdomain of it, and `http://localhost` with an optional port for development; no path, and no default port such as `:443`, which browsers leave out of the origin they report, so it would never match). `AUTH_WEBAUTHN_RP_NAME` defaults to `AUTH_MFA_ISSUER`. The relying party settings carry the `AUTH_WEBAUTHN_` prefix, not `AUTH_MFA_`, because passkey sign-in and the vault's PRF slots will share them.
- While it is off, `MfaService::webauthn()` is `false`, no security key route is mounted, every security key call fails with `METHOD_DISABLED` before it touches a port, the factor lists leave `webauthn` out, and no WebAuthn port is called (sealed-port tests keep it so). Keys stored earlier still count as factors, so turning it off never turns an account's second step off: such an account keeps its recovery codes, or answers a second step it cannot finish until the setting is back (fail closed). An account whose only factor is a key and that has no recovery codes is locked out until then, so applications offer recovery codes right after the first key. While it is off, a stored key does not count as the factor that stays (`Factors::usable`, and the `keys` flag of `MfaRepository::remove`), so a required role cannot remove its authenticator and keep only keys it cannot use.
- The facade's opt-in `webauthn` feature brings the verifier; with keys on and no verifier or key storage, `RsAuthBuilder::build` fails with `MfaUnavailable`.

### The Adapter Crate

- `rsauth-webauthn` implements the core port `PasskeyVerifier` with checks written for it on `ring` (SHA-256, ECDSA P-256, Ed25519, RSA) and `serde_json`: a strict CBOR reader (definite lengths, no tags or floats, bounded depth and size, unique keys), COSE keys, authenticator data, client data, and the attestation formats `none` and `packed`. No OpenSSL, no IO, no other new crate. It must not depend on database, HTTP, or other adapter crates (`make boundaries`).
- Algorithms: ES256 (`-7`), EdDSA (`-8`), and RS256 (`-257`, keys of at least 2048 bits), offered in that order.
- **Attestation is not trusted.** The options ask for `attestation: "none"`. A `packed` statement is checked for consistency (self attestation with the credential's own key, or an `x5c` leaf whose key signs), but the certificate chain is never checked against trust anchors: RsAuth takes no decision on which authenticator models are acceptable. Other formats are refused.

### What Is Checked

| Check | Where |
| --- | --- |
| Client data type (`webauthn.create` or `webauthn.get`), the ceremony's challenge, an origin in `AUTH_WEBAUTHN_ORIGINS`, no cross-origin frame | Verifier |
| `rpIdHash` is SHA-256 of `AUTH_WEBAUTHN_RP_ID` | Verifier |
| User present (UP); user verified (UV) when required | Verifier |
| Signature over authenticator data and the client data hash, with the stored key | Verifier |
| Backup state without backup eligibility refused; no trailing bytes | Verifier |
| The ceremony exists, is open, and is bound to this account, purpose, and challenge token or session; taken (deleted) before the check | Core and repository |
| `allowCredentials` lists only the account's keys; a credential the account does not hold is a failed factor | Core |
| The returned user handle, when present, is the account's | Core |
| Backup eligibility never changes for a credential | Core |
| Signature counter (WebAuthn Level 3, section 7.2, step 21): once the stored counter is nonzero, a new counter that is not higher is refused, a drop to 0 included (logged as `rsauth.mfa.webauthn.counter`); a key that keeps no counter answers 0 every time and passes; the stored counter never goes back | Core and repository (compare and set) |
| A credential id is registered once across every account (unique constraint), answered `FACTOR_EXISTS` | Repository |

User verification is **preferred, not required** for a second factor: the password or mailbox was the first factor, and requiring a PIN would refuse many U2F keys. Whether the authenticator verified the user is logged (`user_verified` on `rsauth.mfa.webauthn.attested` and `rsauth.mfa.webauthn.asserted`). Passkey sign-in will require it.

### Ceremonies

- Every begin call stores a ceremony server-side in `auth.webauthn_challenges`: a random 32-byte challenge, the account, the purpose (`verify`, `step_up`, or `register`), and a binding (the SHA-256 hash of the sign-in or enrollment challenge token, or the session id). It lasts 5 minutes (also the browser's `timeout`) and is single use: finishing deletes it first (`DELETE ... RETURNING`), so it cannot be answered twice.
- There is **one open ceremony per account and purpose**: a newer begin replaces the older one, so two tabs cannot both finish, and a flood of begin calls stores nothing extra. A finish without a matching ceremony is a wrong factor counted against the client's IP only, since it carries no assertion to check.
- Revoking an account's challenges (password change, sign-out of other sessions, factor changes) deletes its ceremonies too, and the purge removes expired ones.

### Storage

- `auth.passkeys`, several per account (at most 10, `MAX_PASSKEYS`): the credential id (unique, 1 to 1023 bytes), the COSE public key as received, the signature counter (`bigint` with a `CHECK` for the 32-bit range), the transports, the AAGUID, a label (1 to 64 characters, default "Security key"), the backup eligibility and state, whether the credential is discoverable (from the `credProps` extension; `NULL` when the browser did not say), the user handle, and the creation and last-use times. Deleting an account deletes its keys.
- The **user handle** is the account id's 16 bytes: stable for every key of the account, free of personal data, and what passkey sign-in will look the account up by. Creation options ask for `residentKey: "preferred"` and the `credProps` extension, so part 3 knows which stored keys can sign in without a username.
- Adding a key runs in one transaction with a lock on the account row: the count limit, the unique credential id, and, for enrollment through a challenge, consuming the challenge and refusing when the account has a primary factor by now. The same lock serializes TOTP confirmation through a challenge, so an enrollment challenge plants at most one factor (the fix of part 1 applies to keys too).

### Integration with Two-Factor Authentication

- A key is a **primary factor** (`FactorKind::WebAuthn`, method `webauthn` in session `methods`), like an authenticator app: recovery codes are valid while any primary factor exists, `LAST_FACTOR` refuses removing the last primary factor of a required role, and removing the last one otherwise deletes the recovery codes.
- **Sign-in**: an account with a key gets `mfa_required` with `webauthn` among the factors. `begin` with the challenge returns request options; `finish` with the challenge and the assertion answers an `aal2` session. Failed assertions count toward the account's MFA lockout and the per-IP failure limit, like wrong codes.
- **Step-up**: the step-up begin call opens a ceremony bound to the session; its assertion raises the session to `aal2` (`/auth/mfa/step-up/webauthn/finish`), or serves as the **fresh second factor** of a change (sent as `credential` instead of `code` to `POST /auth/mfa/step-up`, `DELETE /auth/mfa/totp`, the recovery code routes, or the key removal). In Rust that is `MfaProof::Key(&Assertion)`; a code is `MfaProof::Code`, and both convert with `Into`.
- **Registration** while signed in needs what starting an authenticator needs (a step-up while the account has a primary factor, otherwise a recent sign-in), revokes the other sessions and open challenges, and makes the current session `aal2`. A role that requires two-factor authentication can enroll a key through the enrollment challenge instead of an authenticator; that answers a new `aal2` session and revokes every other one.
- **Removing** a key needs a step-up and a fresh second factor, and revokes the other sessions and challenges. Renaming needs a step-up. Listing needs a covered session.
- `GET /auth/me` and the challenge's factor list include `webauthn` while keys are on and the account has one.

### Wire Format

Options and credentials follow the JSON serialization of WebAuthn Level 3: `PublicKeyCredentialCreationOptionsJSON` and `PublicKeyCredentialRequestOptionsJSON` go to `PublicKeyCredential.parseCreationOptionsFromJSON` and `parseRequestOptionsFromJSON`, and the server reads what `credential.toJSON()` returns (`RegistrationResponseJSON`, `AuthenticationResponseJSON`). Binary fields are canonical base64url without padding; `id` must equal `rawId`, and `type` must be `public-key`. Fields a browser adds that this release does not read are ignored, except PRF results (`clientExtensionResults.prf.results`, a vault secret, [ADR-012](./012-vault-security-keys.md)), which are refused.

The policy and the checks live outside the axum adapter, so every framework sends and checks the same (functions first): the core sets the options' policy (`CreationOptions::ATTESTATION` `none`, `RESIDENT_KEY` `preferred`, `CRED_PROPS`, and `verification()`) and holds the shape checks (`check_credential`: `type` and `id`), and `rsauth-contracts` converts between the core types and the JSON (`WebAuthnCreationOptions::from(&options)`, `WebAuthnRequestOptions::from(&options)`, `Attestation::try_from(&credential)`, `Assertion::try_from(&credential)`, `PasskeyResponse::from(&key)`), which the axum routes and applications with the facade's `contracts` feature both call. Without it, `check_credential` with `Attestation::decode` and `Assertion::decode`, and `rsauth::base64url`, do the same by hand.

### Routes

Mounted only while `AUTH_MFA` and `AUTH_MFA_WEBAUTHN` are on: `POST /auth/mfa/webauthn/begin` and `/finish` (public, rate limited), `POST /auth/mfa/step-up/webauthn/begin` and `/finish` (signed in), `POST /auth/mfa/webauthn/register/begin` and `/finish` (signed in, or public with an enrollment challenge; rate limited), `GET /auth/mfa/webauthn`, and `PATCH` and `DELETE /auth/mfa/webauthn/{id}` (signed in).

### Logs

`rsauth.mfa.webauthn.attested`, `rsauth.mfa.webauthn.asserted`, `rsauth.mfa.webauthn.rejected` (with a `reason` such as `challenge`, `origin`, `rp-id`, `signature`, `unknown-credential`), `rsauth.mfa.webauthn.counter`, and the shared `rsauth.mfa.enrolled` and `rsauth.mfa.removed` with `factor=webauthn`. Credentials, challenges, client data, signatures, and public keys are never logged.

### Relation to the Vault

The vault's `security_key` slots ([ADR-007](./007-e2ee-vault.md)) wrap the data key under a key derived from the WebAuthn PRF extension (FIDO2 `hmac-secret`), evaluated on the client; the server only stores the slot's `credential_id` and `prf_salt`. Both features use the same credentials and relying party, so a client can register one key for both: `PasskeyResponse.credentialId` is the value a `security_key` slot stores. The server does not link them: removing a key from two-factor authentication leaves its vault slot, and the PRF output never reaches the server. [ADR-012](./012-vault-security-keys.md) adds the client side: `rsauth_vault::prf::extend_creation` and `extend_request` (`extendCreationOptions` and `extendRequestOptions` in `@rsauth/vault`) add the `prf` inputs to the registration, second-step, and step-up options this server issues, so one touch proves the factor and unlocks the vault when the slot's relying party id is `AUTH_WEBAUTHN_RP_ID`. The server's options stay as they are; clients split the credential (`prf::split`, `splitCredential`) and send only the body without the PRF result, and the server refuses a credential that still carries one (`VALIDATION_ERROR` on `credential.clientExtensionResults.prf`).

### Trade-Offs

- **Hand-written checks** mean this crate carries the parsing risk a mature library would share with more users. The parsers are strict and bounded, every check has a refusal test with a software authenticator, and the dependency set stays small. RS256 is tested for parsing only, since `ring` cannot generate RSA keys for a test authenticator; ES256 and EdDSA are tested end to end.
- **Recorded ceremonies** (`crates/rsauth-webauthn/tests/recorded.rs`, sources in `tests/fixtures/README.md`) guard against a mistake the verifier and the tests' own encoders share. They cover ES256 only: the W3C Level 3 test vectors for `none` and for `packed` self attestation (relying party `example.org`, each a registration and an assertion of the same credential, signature counter 0, backup flags set), and one `packed` attestation with an `x5c` certificate signed by a separate root, made once with Python's `cryptography` (user verification, counter 1, no backup flags). For each, the registration verifies, the registered key verifies the assertion, and another origin, relying party id, or challenge, the registration's client data in an assertion, a changed signature byte, or a changed attestation signature is refused. EdDSA, RS256, authenticators that send a user handle or extensions, and real hardware captures are not among them.
- **One open ceremony per account and purpose** lets anyone who can start one for the account replace the owner's: whoever knows the password (a new sign-in challenge) can cancel the owner's sign-in ceremony, and any session of the account can cancel another session's step-up or registration ceremony, so the owner's finish answers `INVALID_CODE` and must begin again. It is a denial of service only (no ceremony is taken over, since the binding is checked when it is taken), by someone who already holds the password or a session; keying ceremonies by binding as well would remove it at the cost of one row per open challenge or session. Revoking the sessions and changing the password ends it.
- **No attestation trust**: an application cannot restrict accounts to certified authenticator models. That would need trust anchors and policy RsAuth does not have.
- **User verification is not required** for the second factor, so a stolen unlocked security key plus the password passes. A PIN-protected key raises it to `user_verified=true`, which the logs show.
- **Counterless authenticators** (synced passkeys answer zero) get no clone detection; this is the WebAuthn behavior for them.

## Consequences

### Positive

- Phishing-resistant second factors, several per account, behind the same states, lockout, step-up, and recovery codes as authenticator apps.
- No new system dependency; the verifier is pure and testable.
- Part 3 reuses the table, the user handle, the discoverable flag, the verifier, and the ceremony storage.

### Negative

- More routes and contracts for clients to support; WebAuthn needs a secure context (HTTPS or `localhost`) and a browser with Level 3 JSON helpers or a small polyfill.
- The relying party id cannot change without making every key unusable, as WebAuthn binds credentials to it.

### Neutral

- Changing `MfaRepository::remove`, the proof parameters (`impl Into<MfaProof>`), and `MfaCodeRequest.code` (now optional, with `credential`) are source changes for callers before 1.0; the wire stays compatible for clients that send a code.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| `webauthn-rs` | Pulls in OpenSSL, which applications would have to provide for every target |
| Turning keys on through `AUTH_MFA_FACTORS` or the presence of `AUTH_WEBAUTHN_RP_ID` | The relying party settings will be shared with passkey sign-in and the vault, so their presence cannot mean "second factor on" |
| Ceremony state in a signed client cookie or token | Needs a second secret and cannot be made single use without server state anyway |
| Several open ceremonies per account and purpose | More storage and a flood vector for no gain; a person finishes one ceremony at a time |
| Requiring user verification for the second factor | Refuses many U2F keys that have no PIN, for little gain over the password as first factor |
| Checking attestation chains against the FIDO Metadata Service | A policy and an outbound fetch RsAuth does not want to own |

## References

- [Issue #11](https://github.com/host39/rsauth/issues/11)
- W3C Web Authentication Level 3, RFC 8152 / RFC 9053 (COSE), RFC 8949 (CBOR)
- [ADR-007](./007-e2ee-vault.md), [ADR-008](./008-two-factor-authentication.md)
