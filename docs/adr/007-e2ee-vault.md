# ADR-007: End-to-End Encryption Key Vault

## Status

Accepted

## Context

Applications on RsAuth want optional end-to-end encryption (E2EE): their clients encrypt records before upload, and the server stores ciphertext it cannot read (issues #8 and #9). Each application building its own key management means each one gets the hard parts (key wrapping, recovery, rollback, two devices racing) separately and slightly wrong. The shape follows GoAuth's E2EE design (a client-made data key, one key-encryption key per slot, opaque wraps on the server), adapted to RsAuth:

- **The server sees sign-in passwords.** Classic password sign-in sends the password to the server, and SSO accounts have none, so the sign-in password cannot protect data the server must not read. A slot unlocked by the sign-in password waited for OPAQUE (issue #12); [ADR-016](./016-vault-password-slots.md) adds it as the `password` kind, keyed by OPAQUE's export key, which the server never sees.
- **Functions first, isolated capabilities.** Like a sign-in method ([ADR-003](./003-sign-in-methods.md)), the vault is chosen at startup, and while it is off no service, route, or table access exists.
- **Generic.** RsAuth knows nothing about the application's records. It stores keys; the application stores its encrypted records in its own tables and asks RsAuth whether encryption is on and which key is current.
- **Hostile server.** The vault must stay safe against a reader of the database, and must let a client that holds the key detect a server that changes or drops its slots, and, with its own memory of the epoch, one that rolls them back.
- **A stolen session token** must not be enough to turn encryption off or remove a user's way back in.

## Decision

### Key Hierarchy

- The **data key (DEK)** is 32 random bytes made on a client, with a **key id** (`kid`, 16 random bytes). The application encrypts its records with the DEK.
- A **slot** holds the DEK wrapped (encrypted) under a **key-encryption key (KEK)** derived from that slot's secret. Any one slot unlocks the vault; a user may hold many at once (a passphrase, two security keys, a recovery key). Adding or removing a slot never touches the data.
- The server stores the vault **header** (`kid`, `epoch`, `verifier`, `seal`) and its slots. It never sees a DEK, a KEK, or a slot secret.

| `kind` | Secret | KEK | Per user |
| --- | --- | --- | --- |
| `passphrase` | Encryption passphrase, Unicode NFC, at least 12 characters | Argon2id with the slot's stored parameters, then HKDF-SHA256 | 0 or 1 |
| `recovery_key` | 32 random bytes shown once | HKDF-SHA256 | 0 to 10 |
| `security_key` | WebAuthn PRF output (FIDO2 `hmac-secret`, 32 bytes) of a hardware key or passkey, evaluated on the slot's `prf_salt`; the ceremonies, the slot's relying party id, and platform support are in [ADR-012](./012-vault-security-keys.md) | HKDF-SHA256 salted with `prf_salt` | 0 to 10, one per credential |
| `password` | OPAQUE export key (64 bytes) of the account's current password registration, which the client gets at registration, sign-in, and change; only while password sign-in is enabled ([ADR-016](./016-vault-password-slots.md)) | HKDF-SHA256 salted with the slot's `salt` | 0 or 1, never the only slot |

A vault has at least one slot and at most 24; the last slot cannot be removed, and a set of slots that are all `password` slots is refused, since a password reset makes that slot stale for good ([ADR-016](./016-vault-password-slots.md)).

### Formats (Scheme `rsauth/v1`)

Binary values travel as base64url without padding. Associated data and MAC input are **framed**: a label naming the purpose and version, then each field, each part as a 4-byte big-endian length and its bytes. An optional field is empty when absent and `0x01` followed by its bytes when present.

- **KEK:** `HKDF-SHA256(ikm, salt, info)` with `info` `rsauth/vault/kek/<kind>/v1`; `ikm` is the 32-byte Argon2id output, the recovery key, the PRF output, or the OPAQUE export key; `salt` is `prf_salt` for security keys, the slot's `salt` (16 to 64 bytes, 32 from the client) for password slots, and empty otherwise. Argon2id defaults: m = 64 MiB, t = 10, p = 1 (about one second in a laptop browser); clients and the server refuse m outside 19456 to 131072 KiB (19 to 128 MiB), t outside 1 to 16, p outside 1 to 4, and salts other than 16 to 64 bytes, so a server cannot make a client hang. The server also refuses a new `rsauth/v1` passphrase slot below OWASP's weakest Argon2id settings: t = 1 needs m of at least 47104 KiB (46 MiB), otherwise t is at least 2. Slots of other schemes, and stored slots, keep the wider bounds, so existing wraps still open.
- **Wrap:** XChaCha20-Poly1305 of the DEK under the KEK with a random 24-byte nonce, written `nonce.ciphertext`. Associated data: `rsauth/vault/wrap/v1`, `kid`, slot `id`, `kind`, `scheme`, and the KEK inputs (`alg`, `m`, `t`, `p`, `salt` for a passphrase; `credential_id`, `prf_salt` for a security key; `salt` for a password slot). A wrap moved to another slot, kind, key, or parameter set fails to open.
- **Seal:** `HMAC-SHA256(seal_key, frame("rsauth/vault/seal/v1", parts))` with `seal_key = HKDF-SHA256(DEK, salt empty, info "rsauth/vault/seal/v1")`. `frame(label, parts)` writes the label and then every part, each as a 4-byte big-endian length and its bytes. The parts are, in order:
  1. `kid`, the 16 raw bytes.
  2. `epoch` as an unsigned 64-bit big-endian integer (8 bytes; at least 1).
  3. `verifier`, the raw 32 bytes (decoded from base64url).
  4. The slot count as an unsigned 32-bit big-endian integer (4 bytes).
  5. One part per slot, sorted by `id` (byte order of the lowercase UUID text), each `frame("rsauth/vault/slot/v1", [id, kind, scheme, label, optional(kdf), optional(prf_salt), optional(credential_id), wrap])`, followed by the optional parts of its kind, each framed under its own label so one can never pass for another: `frame("rsauth/vault/slot/rp_id/v1", [rp_id])` (the UTF-8 text) on a security key slot ([ADR-012](./012-vault-security-keys.md)), and `frame("rsauth/vault/slot/salt/v1", [salt])` (the raw bytes) on a password slot ([ADR-016](./016-vault-password-slots.md)). Other kinds add nothing.

  Inside a slot part, `id`, `kind`, `scheme`, `label`, and `wrap` are the UTF-8 text as stored (`wrap` is the `nonce.ciphertext` text, not decoded). `kdf` is present only for a passphrase slot and is itself `frame("rsauth/vault/kdf/v1", [alg, m, t, p, salt])`, with `alg` as text, `m`, `t`, and `p` as 4-byte big-endian integers, and `salt` as raw bytes. `prf_salt` and `credential_id` are raw bytes (decoded from base64url) and present only for a security key slot. `optional(x)` is empty when `x` is absent and `0x01` followed by the bytes of `x` when present, so an absent field and an empty one differ. `last_used_at` and timestamps are not sealed.

  A client that holds the DEK checks every header it reads (`Keys::check`): each slot must carry exactly the optional fields of its kind (`kdf` on a passphrase slot; `prfSalt`, `credentialId`, and `rpId` on a security key slot; `salt` on a password slot; none on a recovery key slot), as the server stores them, and the seal must match. So a server that changes, adds, drops, swaps, relabels, or downgrades slots, or serves another key, is noticed. The seal alone cannot show that a header is old: see Rollback below.
- **Proof of possession:** `proof = HKDF(DEK, salt kid, info "rsauth/vault/proof/v1")` (32 bytes) and `verifier = SHA-256(proof)`. The client sends the verifier when it creates the vault and the proof with every later change; the server hashes the proof and compares in constant time. The proof shows the caller holds the DEK without revealing it.
- **Header scheme:** every header names its scheme (`scheme`, stored in `auth.vaults.scheme`, [ADR-018](./018-crypto-baseline.md)): `rsauth/v1` is the key id, the verifier, and the seal above. Clients send it on create and rotate; the server accepts only `rsauth/v1` (a `CHECK` on the column, and `Validation` on `scheme`), and the client library refuses a header of any other scheme before it opens a slot (`UnknownVaultScheme`). The scheme is not a seal part: it picks the seal and proof derivations, so a header moved to another known scheme fails the seal anyway. A later scheme comes beside this one, and a vault moves to it by rotation.
- **Record encryption** (`Keys::encrypt`, `Keys::seal_record`): XChaCha20-Poly1305 under the DEK with a random 24-byte nonce, the associated data framed from the algorithm id, the application's label, and its fields. The output is one value: an algorithm id byte (`1` for this AEAD), the nonce, and the ciphertext with its tag. `decrypt` and `open_record` refuse any other id (`UnknownAlgorithm`) and treat a value too short for a nonce and a tag as `Damaged`, so a later algorithm can come beside this one and records move one at a time.

The client library opens only `rsauth/v1` slots; a slot of any other scheme fails with `UnknownScheme`. `scheme` stays in the slot (free text, at most 64 characters of `a-z 0-9 . _ / -`) so a later format can be told apart, and the server checks only the shape of a wrap (a 24-byte nonce, 16 to 256 bytes of ciphertext), whatever its scheme. Handlers for an application's own earlier wrap formats (the `Legacy` trait) were removed with the other backward compatibility before 1.0 ([#31](https://github.com/host39/rsauth/issues/31)).

Clients fail closed on a slot kind they do not know (`SlotKind` is `#[non_exhaustive]`): a header that holds one fails to parse, so they do not guess and they refuse it. The server does the same in the other direction: when the core holds a slot kind the contract cannot name yet, the route answers an internal error (`rsauth.vault.kind-unknown`) rather than label it as another kind, which would break every client's seal check.

### Rules

- **Create** (`POST /auth/vault`, `VaultService::create`): the client sends `scheme`, `kid`, `verifier`, `seal`, at least one slot, and `epoch`, the start epoch the seal covers (1 when absent). The start epoch must be above the epoch of the account's last disabled vault (`VAULT_CONFLICT` otherwise); `GET /auth/vault/next` (`VaultService::next`) names it, and clients take the higher of it and one above the highest epoch they stored, so epochs rise for the life of the account and a client keeps its rollback check across a new vault instead of starting over at a new key id. It needs a sign-in within `AUTH_RECENT_SIGNIN_MINUTES` (`REAUTH_REQUIRED` otherwise, as for an email change), since nothing else proves the caller yet. `VAULT_EXISTS` when the user already has one.
- **Change** (`PATCH /auth/vault`, `VaultService::change`): adds, replaces (rewraps or relabels), and removes slots in one atomic step, with the vault's current `epoch`, the `proof`, and the `seal` of the result. Removing a slot does not revoke a copy of its wrap that someone already holds: with the old secret, that copy still opens the same DEK. Only rotation, which makes a new DEK, revokes it.
- **Labels** must be sent already trimmed: the server refuses a label with leading or trailing whitespace (and one over 64 characters or with control characters) instead of trimming it, because the seal covers the label and the client could not reproduce a changed one.
- **Rotate** (`POST /auth/vault/rotate`): a new `scheme`, `kid`, `verifier`, and full slot set under a new DEK, with the old proof. The application then re-encrypts its records under the new key.
- **Disable** (`POST /auth/vault/disable`): deletes the vault, with `epoch` and `proof`, and records its epoch in `auth.vault_epochs` so the next vault starts above it. The application decides what happens to its records (usually the client rewrites them in plaintext first).
- **Stale password slots.** Every slot answer carries `stale`, which the server computes on read and does not seal: `true` for a password slot whose wrap was made under an earlier registration of the account's password (a change without the rewrap, a reset, a new OPAQUE setup), for an account without a password, or while password sign-in is off; `false` for every other kind. The client's unwrap is the proof (`VaultError::StalePassword`); see [ADR-016](./016-vault-password-slots.md).
- **Used** (`POST /auth/vault/slots/{id}/used`): sets a slot's `last_used_at`, so the settings page can show stale keys. No proof: it changes nothing a client relies on.
- **Epoch.** Every write that changes the header carries the epoch it read; the server stores `epoch + 1` only when the stored epoch still matches, otherwise `VAULT_CONFLICT` (409) and the client reads the vault again. Two devices cannot replace each other's slots.
- **Rollback.** The server cannot be trusted with epochs: it can serve an old header whose seal is genuine. A client therefore remembers the highest epoch it has seen for the account and reads the vault with `Keys::current(header, seen)`, which does everything `Keys::check` does and fails with `VaultError::Rollback` when `header.epoch` is lower than `seen`. The client stores `header.epoch` after each check. A client that has no memory (a new device, a wiped store) cannot detect a rollback.
- **Proof.** Every write after creation needs a valid proof (`PROOF_INVALID`, 403). A stolen session token can read the opaque header, but cannot remove slots, add a slot of its own, rotate, or turn encryption off. Proofs are 256-bit values, so they are not rate limited.
- **Plaintext secrets** never travel: request bodies refuse unknown fields, so a body with a `passphrase` or `recoveryKey` field fails validation.
- **Status** (`VaultService::status`): `{ kid, epoch }` or none. Application servers use it to refuse plaintext while a vault exists and envelopes of any other `kid`.
- Account deletion cascades to the vault. Administrators can neither read nor reset a vault: a password reset restores sign-in, never data, and leaves a password slot stale.

### Isolation

`AUTH_VAULT=true` turns the vault on (off by default). While it is off, `RsAuth::vault()` is `None`, the axum router has no vault routes, and the vault ports are never called (a sealed-port test keeps it so). The tables exist either way, since migrations do not depend on configuration.

### Web Clients

The npm package `@rsauth/vault` is `rsauth-vault` compiled to WebAssembly (crate `rsauth-vault-wasm`), so browsers run the same code and test vectors as native clients instead of a second implementation. With the release build, the default Argon2id passphrase slot (64 MiB, 10 passes, one lane) takes about half a second in Node on a 2.1 GHz server core; phones and older laptops take longer.

## Consequences

- **Trust on first use.** A client that has never held the DEK cannot tell a genuine vault from one the server made up, or tell "no vault" from the truth. Applications should show each account's encryption state, and a client that knows a key must refuse a header that turns encryption off or changes the key without a valid seal.
- **Microsoft sign-in callers cannot create a vault**, as RsAuth does not know when they signed in; they can still unlock and change one that exists.
- **The proof is a long-lived bearer value.** Anyone who records it (the server itself, a TLS-terminating proxy) can make changes until the next rotation, though still not read data. Rotation replaces it.
- **Rollback of records, deletion, and metadata** stay outside the vault's protection; they belong to the application's format.
- **Data loss is final.** Losing every slot secret makes the data unreadable for everyone; clients should urge at least two slots of different kinds.

## Alternatives Considered

- **The sign-in password as a slot now.** Rejected at the time: the server saw it (classic sign-in) or it did not exist (SSO). Done with OPAQUE's export key in [ADR-016](./016-vault-password-slots.md); SSO accounts still have none.
- **Server-assigned slot ids.** Rejected: the client could not seal the header before sending it.
- **Separate routes per slot operation** (`POST`, `PUT`, `DELETE /auth/vault/slots/{id}`). Rejected for one atomic `PATCH`: a migration or a passphrase change often replaces one slot and adds another, which must happen together under one seal, and `DELETE` bodies are dropped by some proxies.
- **A server-side copy when an application migrates its own key storage into the vault.** Rejected for a client-side one: the server cannot compute the verifier or the seal, so the first session to write after the copy could claim them.
