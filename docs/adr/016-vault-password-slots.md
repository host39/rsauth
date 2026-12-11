# ADR-016: The OPAQUE Password as a Vault Slot

## Status

Accepted (issue #12, "the password as an E2EE key"). Amends [ADR-007](./007-e2ee-vault.md) and [ADR-011](./011-opaque-password-authentication.md). Amended by [ADR-017](./017-opaque-setup-rotation.md): during a rotation of the OPAQUE setup, a record under the previous setup counts, and the rekey after a sign-in is one more step after which the client rewraps the slot.

## Context

[ADR-007](./007-e2ee-vault.md) left out a slot unlocked by the sign-in password, because the server saw the password. Since [ADR-011](./011-opaque-password-authentication.md) password sign-in is OPAQUE only: every registration and sign-in gives the client a 64-byte **export key** that the server never sees and cannot compute, and that stays the same for every sign-in with the same registration. Unlocking the vault with the password a person already types saves them a second secret.

The export key is bound to one registration of the password, not to the password itself. A password change, an administrator's enrollment, a recovery by email ([ADR-013](./013-smtp-mailer.md)), or a new `AUTH_OPAQUE_SETUP` gives another export key, and only the change is made by a client that still holds the old one. Constraints:

- The server must never see the export key or the key derived from it.
- Sign-in methods stay isolated ([ADR-003](./003-sign-in-methods.md)): the vault must not call into the OPAQUE service, and a vault without password sign-in must not touch OPAQUE storage.
- Formats carry their version and algorithm (issue #13), like every other slot kind.
- No compatibility is promised before 1.0.0, but migrations stay append-only.

## Decision

### Slot Kind and Key

A new slot kind `password`, at most one per vault. Its key-encryption key is `HKDF-SHA256(export_key, salt, info "rsauth/vault/kek/password/v1")`, with a random per-slot `salt` (32 bytes from the client; the server accepts 16 to 64). The wrap is XChaCha20-Poly1305 under the `rsauth/v1` scheme like the other kinds, and its associated data adds the salt after the common fields. The seal frame of the slot appends `frame("rsauth/vault/slot/salt/v1", [salt])` (the raw salt) as its ninth part, under a label of its own, so it never encodes like the relying party id of a security key slot (ADR-012); the client refuses a header whose password slot lacks `salt` or carries `rpId`, and any other slot that carries `salt`. Only the client derives the key, wraps, and unwraps: `rsauth_vault::password` (`new_salt`), `Keys::password`, `Secret::Password`, and in `@rsauth/vault` `passwordSlot`, `findPasswordSlot`, and the `{ kind: "password", exportKey }` secret. The key itself is never handed out (no `kek` function in the public API, no `passwordKek` in the package): it wraps the data key and nothing else, so no application data shares its domain.

The Rust OPAQUE client (`rsauth::opaque`) returns the export key from the registration finish and the login finish in a `Zeroizing` buffer and wipes opaque-ke's own copy. `@serenity-kit/opaque` returns `exportKey` the same way; it cannot be wiped in JavaScript.

### Available Only With Both Features

The vault service gets OPAQUE storage only when password sign-in is enabled (`AUTH_METHODS` holds `password`) and the vault is on. Otherwise a `password` slot is refused (`VALIDATION_ERROR` on the slot's `kind`, "Password slots need password sign-in."), and a sealed-port test keeps the OPAQUE ports untouched. An account without an OPAQUE record (an invited account before enrollment, an SSO account) gets "The account has no password to make a password slot from."

### Stale Detection

The server binds every new or rewrapped password slot to the account's current record: it stores `password_record`, the SHA-256 of the record's random credential identifier, which ADR-011 makes fresh on every registration (sign-up, change, enrollment). Only a record this server's sign-in accepts counts: `OpaqueRepository::identifier` takes the suite and the server keys of `AUTH_OPAQUE_SETUP` and, during a rotation, of `AUTH_OPAQUE_SETUP_PREVIOUS` ([ADR-017](./017-opaque-setup-rotation.md)), and answers `None` for a record of another, as sign-in treats it as missing. On every read of the vault (`GET /auth/vault`, and the answers of create, change, and rotate), a password slot reads `stale: true` when its binding no longer matches the account's record, when the account has no record, or when password sign-in is off. A replace that keeps the same wrap (a relabel) keeps the binding; a new wrap takes the current one.

So after a recovery reset or an administrator's enrollment the next `GET /auth/vault` shows the slot as stale, and the client offers the other slots instead of a password that no longer opens anything. The flag is a hint the server computes and does not seal; the client's unwrap is the proof: a password slot that fails to open reports `VaultError::StalePassword` ("StalePassword" in the npm package) rather than `WrongSecret`, since an export key from a finished OPAQUE exchange is right by construction.

### Lifecycle

- **Create:** after a sign-in, the client derives the key from that sign-in's export key and adds the slot with a vault `PATCH` (proof and seal as usual), or includes it in `create` or `rotate`.
- **Unlock:** after each sign-in, `findPasswordSlot(header)` and `open` with `{ kind: "password", exportKey }`. No second prompt.
- **Password change:** the change finish gives the client the new export key. Right after it, the client rewraps the slot (`Keys::password` with the same slot id, then a `replace`) in one `PATCH`. If that step is lost (a closed tab, a crash), the slot turns stale; the person unlocks with another slot and the client replaces it.
- **Rekey** after a rotation of the OPAQUE setup ([ADR-017](./017-opaque-setup-rotation.md)): a sign-in under the previous setup gives the old export key (the slot opens), and the rekey that follows gives a new one. Right after `rekey_finish` the client rewraps the slot as after a password change; until then it reads stale.
- **Reset** (enrollment or recovery by email): the client that sets the new password never held the data key, so the slot is dead. It reads stale; after unlocking with another slot the client replaces it.

### Never the Only Slot

The server and the client refuse a slot set in which every slot is a password slot (`VALIDATION_ERROR` on `slots`, "A password slot cannot be the only slot: add a recovery key or another slot."), on create, change, and rotate. A reset makes a password slot permanently stale, and a reset can be started by an administrator or by anyone who reads the person's mailbox, so a lone password slot would let them destroy the data. A person can still keep a single slot of any other kind (one passphrase, one recovery key, one security key), as before.

### Storage

Migration `20261218120000_add_vault_password_slots` adds `password` to `auth.vault_slots.kind`, the columns `salt text` and `password_record bytea` (32 bytes), a check that both are set exactly for password slots, and a partial unique index (`vault_slots_password_key`) for one password slot per user. The new `OpaqueRepository::identifier(user, suite, server_key)` reads the record's credential identifier when the record was made with that suite and server key.

### Threat Model

- A reader of the database alone gets the wrap, the salt, and the binding digest, none of which helps without the export key, which needs the password and an OPAQUE exchange with the server's setup.
- Against a compromised server, a password slot is only as strong as the sign-in password. Whoever holds the database and `AUTH_OPAQUE_SETUP` (a hostile server, or a thief of both) can run the OPAQUE exchange of the account's record alone and test password guesses offline, each at the cost of the client's Argon2id stretching; a guess that opens the record also gives the export key that unwraps the slot. During a rotation ([ADR-017](./017-opaque-setup-rotation.md)) the previous setup counts as well. People who need more than their password's strength against such an attacker keep the data behind a passphrase, a recovery key, or a security key instead.
- A hostile server can lie about `stale`; at worst a client tries the unwrap and gets `StalePassword`, or skips a slot that would have opened.
- The binding is set when the server stores the wrap, from a read of the record just before the vault's save, not in its transaction. A session that kept an old export key could rewrap after another device changed the password; the change and reset revoke the other sessions and challenges, which narrows this to a request already in flight, and the slot then reads fresh but fails to open (`StalePassword`), with other slots still working. Reading the record inside the save would not close this: the client made the wrap before the request, so the server cannot tell which registration it came from.

## Consequences

### Positive

- A person unlocks the vault with the password they sign in with; the server learns nothing new.
- Password changes keep the vault open with one extra request, and resets fail safe: the slot is marked stale, never silently wrong.

### Negative

- A lost rewrap after a change leaves a stale slot until the person unlocks with another one.
- Every vault with a password slot needs a second slot, which is one more step at setup.
- The export key passes through JavaScript as bytes, which cannot be wiped.
- Older clients fail closed on the new kind (`SlotKind` is `#[non_exhaustive]`): they cannot read a vault that holds a password slot until they update.

### Neutral

- `stale` is in every slot answer (always `false` for other kinds) and is not sealed.
- A new `AUTH_OPAQUE_SETUP` without the old one as `AUTH_OPAQUE_SETUP_PREVIOUS` makes every record answer as missing, so every password slot reads stale until its owner registers again; with it ([ADR-017](./017-opaque-setup-rotation.md)) slots stay fresh until each rekey.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| Rewrap in the same request as the OPAQUE change finish (issue #12's suggestion) | Couples the password routes to the vault, which breaks method isolation, and the change finish would need the vault proof and seal |
| The server deletes the password slot on reset | The seal covers the slot set, so a server-side delete makes every client report a changed vault (`Seal`) |
| Bind the slot to the record's change time | Two registrations can share a timestamp (clock resolution, a fixed clock in tests); the random identifier cannot collide |
| Allow a lone password slot, with a warning | A reset by anyone who reads the mailbox, or by an administrator, would destroy the data |
| Use the export key directly as the key | No per-slot salt and no domain separation from other uses of the export key |
| Store the stale flag | Must be updated by every password write in every method, coupling OPAQUE to the vault; computing it on read needs no write |

## References

- [Issue #12](https://github.com/host39/rsauth/issues/12), issue #13 (cryptography baseline)
- [RFC 9807: The OPAQUE Augmented PAKE Protocol](https://www.rfc-editor.org/rfc/rfc9807) (section 6, `export_key`)
- [ADR-007](./007-e2ee-vault.md), [ADR-011](./011-opaque-password-authentication.md), [ADR-012](./012-vault-security-keys.md), [ADR-013](./013-smtp-mailer.md)
