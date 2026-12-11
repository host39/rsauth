# ADR-017: Rotating the OPAQUE Server Setup

## Status

Accepted (issue #12). Amends [ADR-011](./011-opaque-password-authentication.md), which left key rotation for later, and [ADR-016](./016-vault-password-slots.md).

## Context

Every OPAQUE record depends on the server setup `AUTH_OPAQUE_SETUP` ([ADR-011](./011-opaque-password-authentication.md)): the OPRF seed derives each record's OPRF key, and the server's key pair takes part in every key exchange. Replacing the setup made every record answer like a missing one, so every person needed a recovery or an administrator's enrollment. An operator must still be able to replace it: after a suspected leak, when a key policy asks for it, or when a later suite needs a new setup.

The server cannot move a record to a new setup on its own: a record is sealed under a key the client derives from the password and the OPRF output, and the server never sees the password. Only a client that knows the password can register it again under the new setup. Each record already stores the public key of the setup that made it, so the server can tell which setup a record needs. Constraints:

- **No enumeration.** The answer to a sign-in start must not tell whether an account exists, whether it has a record, or which setup made the record: the same size, the same work, and nothing that tells setups apart before the password is proven.
- **No second password prompt.** The person typed the password once to sign in; the move must not ask for it again or run a second sign-in.
- **A stolen session must not set a password.** A password change proves the current password ([ADR-011](./011-opaque-password-authentication.md)); a re-registration that needed only a session would let a session thief choose the password.
- **The export key changes.** A new registration gives a new export key, which the vault's password slot ([ADR-016](./016-vault-password-slots.md)) is wrapped under.
- **Method isolation and functions first** stay as they are: the move belongs to the OPAQUE service and its routes; the vault learns nothing new beyond which setups count.

## Decision

### Two Setups at a Time

A new optional setting `AUTH_OPAQUE_SETUP_PREVIOUS` (`AuthConfigBuilder::opaque_previous`) holds the setup before a rotation. One previous setup is enough: a rotation ends before the next begins. New records (sign-up, change, enrollment, recovery) always use the current setup. A sign-in start looks up the account's record and answers it with the setup whose public key the record carries, the current or the previous one; a record of neither (or of another suite), an account without a record, and an unknown username get the fake record of the current setup, as before.

Startup refuses a previous setup that is the current one again, that does not parse (as text, or for the OPAQUE adapter), or that is set while password sign-in is off (where it would silently answer nothing). It also refuses a previous setup whose server public key is the current one's, since records could then not tell which setup made them.

### The Same Answer for Every Setup

Answering under the previous setup costs what answering under the current one costs (the setup is parsed on every call either way), and the credential response has the same size. The server's public key travels inside the masked part of the response, which only the right password unmasks, and the OPRF evaluation looks random without the password; a client without the password therefore cannot tell which setup answered. The setup is chosen after the account's record is read, which every start does, so the storage work is the same too. The fake record keeps using the current setup. Tests check that a record under the previous setup, a record under the current setup, and an unknown username get answers of the same size, expiry, and storage work, and fail the same way with a wrong password.

### The Rekey After a Sign-In

When a sign-in proves a record of the previous setup, its finish stores a **rekey grant**, an OPAQUE state with the purpose `rekey-grant`, and hands its token to the client with the outcome (`OpaqueSignIn::rekey`; on the wire `rekey` in the `200` session or the `202` challenge). The grant names the account, the credential identifier of the record the sign-in proved, a fresh credential identifier for the record to come, and the start time of the sign-in that proved the password, and it lasts the recent sign-in window (`AUTH_RECENT_SIGNIN_MINUTES`), which leaves time for a second step. If storing the grant fails after the session was issued, the session is withdrawn and the sign-in fails, so no session exists without the answer that carries the grant.

With the session the sign-in gave (or the second step gave), the client then registers the same password under the current setup in two round trips:

1. `rekey_start` (`POST /auth/opaque/rekey/start`, signed in): the grant's token and a registration request. The grant is spent, and is honoured only for the account it names, from a password session created at or after the sign-in's start, and while the account's record is still the one the sign-in proved, under the previous setup. While the account has a second factor, a recent `aal2` session is required, which the second step of that sign-in gives. Nothing counts toward the lockout: the sign-in proved the password. The answer is a registration response under the current setup and a 60-second token for a state with the purpose `rekey`, which carries the grant's account, identifiers, and sign-in time.
2. `rekey_finish` (`POST /auth/opaque/rekey/finish`, signed in): that token and the registration record. It takes only a `rekey` state, never a grant, so a client cannot skip the start's checks by sending the grant here with a record of its own making. It checks the caller again (the account, a password session created at or after the sign-in's start, and a recent `aal2` session while the account has a second factor). Under the account's row lock, the new record replaces the old one only while the old one is still the record the sign-in proved (its credential identifier) under the previous setup's key; a change, a reset, or another device's move in between wins, and the rekey fails with a validation error on `rekey`. Sessions, second factors, and pending enrollments stay, since the password did not change.

The binding to the sign-in, not only to a session, keeps the promise that a stolen session cannot choose a password: the grant's token is answered once, to the client that proved the password, and an older session, a session of another sign-in method, or another account's cannot use it. The grant and the state of a started move have separate purposes, so each token works only for its own step; were they one purpose, a leaked grant and any session of the account (a stolen one, or one from email or OpenID Connect sign-in) would replace the record with keys of an attacker's choosing. The existing password change is not reused, because it proves the current password a second time, which needs the password typed or kept for a second sign-in under the previous setup.

### The Export Key and the Vault

The rekey is a new registration, so it gives a new export key. While the account's record is under the previous setup, the vault counts it as the account's record ([ADR-016](./016-vault-password-slots.md): `OpaqueRepository::identifier` takes the server keys of both setups), and its password slot stays fresh, since a sign-in under the previous setup gives the same export key as before. After the rekey the record has a new credential identifier, so the slot reads `stale: true` until the client wraps it again. The client holds both export keys at that moment (the sign-in's and the rekey's), so right after `rekey_finish` it unlocks the vault with the old one and replaces the slot with a wrap under the new one in one vault `PATCH`, as after a password change. If that step is lost, the slot reads stale and the person unlocks with another slot.

The rekey changes nothing about the strength of a password slot: against a compromised server (the database and `AUTH_OPAQUE_SETUP`, or the previous setup while it is kept), a password slot is only as strong as the sign-in password. Whoever holds both can run the OPAQUE exchange of a record alone and test password guesses offline, each at the cost of the client's Argon2id stretching, and every guess that opens the record also gives the export key that unwraps the slot. During a rotation this holds for both setups.

### Operator Steps

1. Generate a new setup (`rsauth::opaque::generate_setup()` or the example `opaque-setup`).
2. On every instance at once, move the current value of `AUTH_OPAQUE_SETUP` to `AUTH_OPAQUE_SETUP_PREVIOUS` and set the new one as `AUTH_OPAQUE_SETUP`. Clients that understand `rekey` move records as people sign in.
3. Watch `AdminService::opaque_records` (`GET /admin/opaque/records`): `previous` counts the records still under the previous setup and falls as people sign in.
4. Remove `AUTH_OPAQUE_SETUP_PREVIOUS` once `previous` reaches `0`, or when the remaining accounts may recover their passwords. Records still under it then get the fake answer (logged as `rsauth.opaque.setup-changed`) and need a recovery by email ([ADR-013](./013-smtp-mailer.md)) or an administrator's enrollment.

A rotation after a suspected leak of the setup is weaker than one on a schedule: while the old setup still answers, a holder of it and of a stolen record table can still mount the offline attack ADR-011 describes against records not yet moved. Shorten step 3 accordingly, or skip the previous setup and reset passwords.

### Storage

Migration `20261219120000_add_opaque_rotation` adds `rekey-grant` and `rekey` to the purposes of `auth.opaque_states`, the column `proved` (the credential identifier of the record a grant's sign-in proved), and an index on `auth.opaque_credentials (server_key)` for the counts. The repository port gains `rekey` (the conditional replace, matching the server key and the proved identifier), `count` (records per suite and server key), and `identifier` takes a list of server keys.

## Consequences

### Positive

- An operator replaces the setup without locking anyone out; people who sign in during the rotation move without noticing.
- The answer to a sign-in start still tells nothing about the account, its record, or its setup.
- The rekey keeps the rule that only a proven password registers a new one; a stolen session alone cannot.
- Administrators see how many accounts still depend on the previous setup.

### Negative

- Accounts that do not sign in during the rotation lose their password when the previous setup goes, and need a recovery or an enrollment.
- Clients need a new step after a sign-in that carries `rekey` (one more round trip and an Argon2id run), and a vault password slot needs one more `PATCH`; a client that ignores `rekey` keeps working until the previous setup goes.
- During the rotation, the previous setup is still a root secret to keep, and a leaked one keeps working for the records not yet moved.

### Neutral

- Every rekey grant and every started move is an OPAQUE state like the others, deleted by `purge` when it expires.
- A password change of a record under the previous setup proves it with that setup and stores the new record under the current one, which moves it too.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| Several previous setups | One rotation at a time is enough; every extra setup is one more root secret to keep and one more key per vault read |
| Reuse the password change for the move | It proves the current password again, so the client would keep the password for a second sign-in under the previous setup, or ask for it again |
| A rekey with the session only | A stolen session could then choose the password, which the password change rules out |
| Send the registration request with every sign-in | Every sign-in would pay for a move that is rarely due, and the client cannot know whether it is due before the answer |
| Re-wrap records on the server | Impossible: the server cannot open a record without the password |
| Answer unknown usernames with the previous setup during a rotation | Changes nothing an attacker can see (the answers look the same) and would keep the previous setup in use after its records moved |

## References

- [ADR-011](./011-opaque-password-authentication.md), [ADR-013](./013-smtp-mailer.md), [ADR-016](./016-vault-password-slots.md)
- [RFC 9807: The OPAQUE Augmented PAKE Protocol](https://www.rfc-editor.org/rfc/rfc9807)
- [Issue #12](https://github.com/host39/rsauth/issues/12)
