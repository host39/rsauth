# ADR-008: Two-Factor Authentication with Authenticator Apps and Recovery Codes

## Status

Accepted (part 1: authenticator app codes, recovery codes, the second sign-in step, lockout, and step-up). Part 2, security keys and passkeys as a second factor, is [ADR-009](./009-security-keys.md); passkey sign-in follows in part 3 on the shape recorded here.

## Context

A stolen or guessed password, or a mailbox someone else reads, is enough to take over an account today. Applications ask for a second factor (issue #11). The design follows GoAuth's MFA (factors, login states, step-up, lockout, recovery codes that need a primary factor), adapted to RSAuth:

- **Functions first** ([ADR-004](./004-functions-first.md)): every step must be reachable without axum, and the login states must be plain Rust values an application on any framework can answer.
- **Isolation** ([ADR-003](./003-sign-in-methods.md), [ADR-007](./007-e2ee-vault.md)): while the feature is off, nothing of it runs, no table is touched, and every existing answer stays byte-for-byte the same.
- **Pure core**: the core holds the rules (time steps, skew, replay, lockout, recovery code format) but no crypto crate; encryption and MACs sit behind a port in `rsauth-crypto`.
- **Sessions already record** `methods` and `assurance`, so a second factor shows as `{password, totp}` and `aal2` without a new session model.
- **Compatibility** ([ADR-002](./002-lockout-and-upgrades.md)): the existing sign-in calls keep compiling and keep their answers while the feature is off; new tables and columns are expand only.

## Decision

### Turning It On

- `AUTH_MFA=true` turns two-factor authentication on (default `false`). While it is off, `RsAuth::mfa()` is `None`, no MFA route is mounted, `GET /auth/me` has no `mfa` field, no MFA port is called (a sealed-port test keeps it so), and every sign-in answers exactly as before. The tables exist either way, since migrations do not depend on configuration.
- While it is on, `AUTH_MFA_KEY` is required: 32 random bytes as base64url, the same on every instance, kept out of the database. It encrypts the authenticator secrets and keys the recovery code hashes (see below).

### Factors

| Kind | Primary | Storage | Rules |
| --- | --- | --- | --- |
| `totp` | yes | `auth.totp_factors`, one per account | RFC 6238: HMAC-SHA1, 6 digits, 30-second steps, `AUTH_MFA_TOTP_SKEW` steps either side (default 1, 0 to 2) |
| `recovery_code` | no | `auth.recovery_codes` | 10 single-use codes, valid only while a primary factor exists |
| `webauthn` | yes | `auth.passkeys`, several per account | Part 2, [ADR-009](./009-security-keys.md), in its own adapter crate `rsauth-webauthn` |

`FactorKind` is `#[non_exhaustive]` so `webauthn` slots in; clients skip a kind they do not know.

- **Authenticator secrets** are 20 random bytes, shown once as base32 and as an `otpauth://totp/` URI (issuer `AUTH_MFA_ISSUER`, default `RsAuth`; label `issuer:username`). They are stored encrypted with XChaCha20-Poly1305 under `AUTH_MFA_KEY` (random 24-byte nonce), with the account id and a version label as associated data, so a secret moved to another account fails to open. The stored value starts with a format version byte (`1`) and the 8-byte id of the key that sealed it (the first bytes of `HMAC-SHA256(key, "rsauth.mfa.key-id")`), both covered by the associated data ([ADR-018](./018-crypto-baseline.md)): the server opens a secret with the key its id names instead of trying each, and refuses an unknown version or key id rather than guess, so another AEAD can come beside this one. `AUTH_MFA_KEY_PREVIOUS` still opens secrets during a key rotation, and a secret opened with it is stored again under the current key at its next accepted code (the store compares the sealed secret it read, so a concurrent change is not overwritten).
- **Key rotation.** The previous key must stay configured until every secret was sealed again: secrets move only on use, so an authenticator not used since the rotation still needs it. Operators tell by `last_step` (the time step of the last accepted code): no confirmed `auth.totp_factors` row may have a `last_step` below the rotation time divided by 30 seconds. Recovery codes are never hashed again, so codes generated before the rotation stop working when the previous key goes. A secret of an unknown format version, of a key that is not configured, or that does not open is an `Internal` error (`rsauth.mfa.secret-version-unknown`, `rsauth.mfa.secret-key-unknown`, `rsauth.mfa.secret-unreadable`, logged with the account id), checked before the attempt is reserved, so it never counts as a wrong code toward the lockout: the person typed nothing wrong, and restoring the key fixes it at once.
- **Replay**: a code's time step must be above the factor's `last_step`. The repository stores the new step only while the stored one is lower, in one statement, so two parallel requests with the same code cannot both pass, and a code accepted once never works again.
- **Enrollment** is two steps: `begin` stores an unconfirmed secret (replacing an earlier unconfirmed one) and returns it; `confirm` with a current code makes it a factor. An unconfirmed secret is not a factor and expires after a day.
- **Recovery codes**: 10 codes of 10 Crockford base32 characters (50 bits each), shown once grouped as `ABCDE-FGHJK` and read leniently (letter case, spaces, and hyphens ignored; `O` reads as `0`, `I` and `L` as `1`). Stored as HMAC-SHA256 under a key derived from `AUTH_MFA_KEY` (HMAC-SHA256 of a fixed label), never in the clear; the previous key's derivation also verifies during a rotation. Generating replaces every earlier code. They work only while a primary factor exists: removing the last primary factor deletes them, and the repository refuses to redeem one without a primary factor.

### Which Sign-Ins Need It

- MFA applies to the first factors `password` and `email`. Microsoft and OpenID Connect sign-in leave MFA to the identity provider in this part. A later option can either require RSAuth's factor on top of a provider sign-in or accept the provider's `amr` / `acr` claims as `aal2`; both need their own threat model.
- Enrollment, step-up, and every MFA change need a session established with a covered method; a Microsoft or OpenID Connect caller gets `403`.

### Sign-In States

A correct first factor of a covered method leads to one of three outcomes:

1. **Session**: the account has no confirmed factor and its role does not require one. As before: a session with `methods` `{password}` (or `{email}`) and `aal1`.
2. **MFA required**: the account has a confirmed factor. No session yet; an opaque **challenge token** (256 bits from the session token issuer, stored as its SHA-256 hash in `auth.mfa_challenges`, valid for `AUTH_MFA_CHALLENGE_MINUTES`, default 5) and the factor kinds the account can use. `MfaService::verify(challenge, code)` with a current authenticator code or an unused recovery code consumes the challenge atomically and answers with a session with `methods` `{password, totp}` (or `recovery_code`) and `aal2`.
3. **Enrollment required**: the role is in `AUTH_MFA_REQUIRED_ROLES` and nothing is enrolled. A challenge token that allows only authenticator enrollment: `MfaService::enroll(challenge)` returns a secret, and `MfaService::finish(challenge, code)` confirms it and answers with an `aal2` session.

The challenge is checked before the factor and consumed after it; a factor that passes while another request consumed the challenge fails with `INVALID_CODE`. Verification refuses a disabled account and, for a password challenge, a password changed after the challenge was issued; both checks run before the code (so a disabled account spends no code), again after it, and once more after the session is stored. That last check closes a race: a password change, a reset, or a disabled account landing between the earlier check and the insert revokes the account's sessions before the new one exists, so the second step withdraws its session and fails as the check does (`INVALID_CODE`, or `403` for a disabled account), as password sign-in does with a password replaced during its check. A change that lands after the insert revokes the session itself. `finish` and enrollment with a security key take the same three checks. `finish` goes further, because its code check writes a factor: the sign-in checks pass first, and the repository confirms the authenticator and consumes the challenge in one transaction, so a spent, expired, or revoked challenge never plants a factor. A password change or reset, an administrator's change to the account, and signing out the other sessions delete the account's open challenges (`MfaRepository::revoke_challenges`), alongside the sessions they revoke.

**Rust API.** A new outcome enum, so the states are values, not errors:

```rust
#[non_exhaustive]
pub enum SignIn {
    Session(Box<SignedIn>),
    MfaRequired(MfaStep),        // token, factor kinds, expiry
    EnrollmentRequired(MfaStep),
}
```

returned by the new calls `PasswordService::sign_in` (since [ADR-011](./011-opaque-password-authentication.md) `OpaqueService::login_finish`, the only password sign-in), `EmailService::redeem_code`, and `EmailService::redeem_token`. The existing `login`, `verify_code`, and `verify_token` keep their signatures and, while MFA is off, their behavior. While it is on, they still answer a session for an account that needs no second step, and fail with `MFA_REQUIRED` or `MFA_ENROLLMENT_REQUIRED` (both `401`) instead of issuing a challenge, so an application that has not moved to `sign_in` can never hand out a one-factor session for a protected account.

**HTTP shape.** `POST /auth/login` (since ADR-011 `POST /auth/opaque/login/finish`) and `POST /auth/email/verify` answer `200` with a session as before, or `202 Accepted` with `{ "data": { "status": "mfa_required" | "mfa_enrollment_required", "challenge", "factors", "expiresAt" } }`. Only accounts with MFA, and only while `AUTH_MFA` is on, ever see `202`, so existing clients see no difference. `202` was chosen over an error with the token in `details`: a challenge token is a credential and belongs in a success body, and error bodies are logged by clients and proxies more readily.

### Lockout

- Wrong second factors count per account in `auth.mfa_failures`, separately from the password lockout: `AUTH_MFA_MAX_FAILURES` (5, from 3 to 10) failures within the failure window (`failure_window`, 15 minutes) lock the second step for `AUTH_MFA_LOCK_MINUTES` (15, at least 5), answered `429 MFA_LOCKED` with `Retry-After`. Each consecutive lock doubles the length (from the stored `lockout_count`), up to one day, until a correct factor clears the count; the purge keeps a record that ever locked, so waiting does not reset the doubling. `AUTH_MFA_TOTP_SKEW` is at most 2. Settings outside these bounds fail at startup, since they would make guessing cheap. Every check is reserved before it runs, in one atomic statement, as for passwords ([ADR-002](./002-lockout-and-upgrades.md)), so parallel guesses get no more checks than the limit. A correct factor clears the count unless a concurrent failure locked it meanwhile.
- Every code check (sign-in, enrollment, step-up, MFA changes) counts. Failures also count toward the per-IP failure limit, and the public MFA routes (`verify`, and `totp/begin` and `totp/confirm` with a challenge) are rate limited per client IP like the other public routes.
- The lock doubles, as the password lockout does. The password lockout does not protect the second step: an attacker who knows the password passes the first step every time, and each correct password clears the password failures, so only the second step's own lockout bounds guesses at a 6-digit code (one in a million per guess, times the skew window). With the defaults, a fixed 15-minute lock would allow about 480 guesses a day; doubling allows a few dozen before every lock lasts a day.
- Challenges are not bound to the client IP: phones switch networks between the two steps, and the token is 256 bits, single use, and short-lived.

### Step-Up

- While an account has a confirmed factor, **sensitive operations** need an `aal2` session that signed in or stepped up within `AUTH_RECENT_SIGNIN_MINUTES`; otherwise `401 STEP_UP_REQUIRED`. An account without a factor whose role is in `AUTH_MFA_REQUIRED_ROLES` (it registered, or its session predates `AUTH_MFA`) gets `401 MFA_ENROLLMENT_REQUIRED` for every sensitive operation; enrolling (`begin` and `confirm` on a signed-in session) needs no step-up, so it stays open. Sensitive: changing the password, starting an address change, every MFA change, administrator writes (create, update, approve, delete, unlock), and vault create, change, rotate, and disable. Other reads are not sensitive, with one exception below.
- **Administrator reads** (`AdminService::list` and `get`, `GET /admin/users` and `GET /admin/users/{id}`) need a session that meets the sign-in policy as it stands now: an administrator with a confirmed factor needs an `aal2` session (`401 STEP_UP_REQUIRED`), and one without a factor whose role is in `AUTH_MFA_REQUIRED_ROLES` enrolls first (`401 MFA_ENROLLMENT_REQUIRED`). The policy otherwise applies only at sign-in, so a one-factor session that predates it (signed in before `AUTH_MFA` was turned on or the role was required) would keep reading every account until it expires. Unlike writes, an `aal2` session of any age passes: reads change nothing, and a fresh second factor every `AUTH_RECENT_SIGNIN_MINUTES` would make an administration screen ask for a code every few minutes. The check reads the factors only for a session below `aal2`, and nothing while MFA is off or for callers MFA does not cover.
- `MfaService::step_up(principal, code)` (`POST /auth/mfa/step-up`) runs the second factor on the current session and raises it to `aal2`, storing the time in the new column `auth.sessions.stepped_up_at` and adding the factor to `methods`. A step-up also counts as a recent sign-in for the checks that already need one (`REAUTH_REQUIRED`).
- One shared core check does this for every service: it reads the account's factors only when the caller is not already a recent `aal2` session, and does nothing while MFA is off or for callers MFA does not cover. The same helper deletes an account's open challenges when its sessions are revoked for security reasons. The services hold it, not each other: the vault and administration do not call `MfaService`.
- **MFA changes** (removing the authenticator, generating or clearing recovery codes) also need a fresh second factor in the request body, so a session left open for a few minutes is not enough to remove the factor.

### Changes and Sessions

- Starting an authenticator while signed in needs a sign-in or step-up within `AUTH_RECENT_SIGNIN_MINUTES` (`401 REAUTH_REQUIRED`), so an older session someone took over cannot enroll its own authenticator before the owner has one.
- Enrolling (confirming) or removing an authenticator revokes the account's other sessions; the current session becomes `aal2` on enrollment. Enrollment through a challenge revokes every session, since there is no current one.
- Removing the last primary factor is refused with `422 LAST_FACTOR` while the account's role is in `AUTH_MFA_REQUIRED_ROLES`, and otherwise deletes the recovery codes with it.
- **No administrator reset** in this part (see Trade-Offs). An opt-in `AUTH_MFA_ADMIN_RESET` (an administrator clears another account's factors, revokes its sessions, logged as `rsauth.mfa.admin-reset`) can follow for deployments without self-serve recovery, together with password recovery by email.
- Registration and first-run setup sign in at once, even when the new account's role requires MFA; the policy applies from its next sign-in. Applications that want enrollment first send the person to it right after.

### Errors

New codes, with statuses and messages in the core: `MFA_REQUIRED` (401) and `MFA_ENROLLMENT_REQUIRED` (401) from the existing calls, `MFA_LOCKED` (429), `STEP_UP_REQUIRED` (401), `LAST_FACTOR` (422), and `FACTOR_EXISTS` (409, an authenticator is already confirmed). A wrong, replayed, or expired code and an unknown or spent challenge reuse `INVALID_CODE`.

### Routes

Mounted only while `AUTH_MFA` is on, relative to the mount point: `POST /auth/mfa/verify`, `POST /auth/mfa/step-up`, `POST /auth/mfa/totp/begin`, `POST /auth/mfa/totp/confirm` (both signed in, or public with a `challenge` for enrollment), `DELETE /auth/mfa/totp`, and `POST` and `DELETE /auth/mfa/recovery-codes`. `GET /auth/me` gains an optional `mfa` summary (enrolled kinds, recovery codes left, whether the role requires MFA; `false` for a caller signed in with a method MFA does not cover). The `DELETE` routes read a JSON body; clients behind proxies that drop `DELETE` bodies call the services through their own route instead.

### Logs

`rsauth.mfa.challenge-issued`, `rsauth.mfa.verified`, `rsauth.mfa.enrolled`, `rsauth.mfa.removed`, `rsauth.mfa.stepped-up`, `rsauth.mfa.recovery-generated`, `rsauth.mfa.recovery-cleared`, `rsauth.mfa.recovery-used`, `rsauth.mfa.code-rejected`, `rsauth.mfa.locked`, `rsauth.mfa.step-up-required`, `rsauth.mfa.enrollment-required`, `rsauth.mfa.reauth-required`, `rsauth.mfa.challenges-revoked`, `rsauth.mfa.session-withdrawn`, `rsauth.mfa.secret-version-unknown`, `rsauth.mfa.secret-key-unknown`, `rsauth.mfa.secret-unreadable`, `rsauth.mfa.ports-missing`. Secrets, codes, recovery codes, and challenge tokens are never logged.

### Trade-Offs

These follow from the design and are stated so applications can decide around them:

- **Enrollment-required sign-in trusts the first factor once.** Before an account of a required role enrolls, its password alone answers an enrollment challenge. Someone who stole the password before the owner enrolled can enroll an authenticator of their own first, and then holds the account. Applications should have those accounts enroll soon after turning MFA on.
- **First enrollment from a fresh session needs only a recent sign-in.** `begin` and `confirm` on an account without a factor ask for a session that signed in within `AUTH_RECENT_SIGNIN_MINUTES`, nothing more: a freshly stolen token or script injected into the web app can enroll. There is no earlier factor to ask for.
- **Any session can hold the second step locked.** Wrong step-up codes count toward the account's lockout, so whoever holds any session of the account (or knows its password) can keep its second step locked, and the owner cannot step up meanwhile. An administrator's password reset revokes every session and challenge of the account.
- **No administrator reset yet.** A person who loses the authenticator and every recovery code is locked out. A planned opt-in `AUTH_MFA_ADMIN_RESET` lets an administrator clear another account's factors.

Applications should confirm an email address for the account and give recovery codes right after enrollment.

## Consequences

### Positive

- One-factor compromise (a leaked password, a read mailbox) no longer takes over an account with a factor, and a stolen session token cannot change the password, the address, the factors, or the vault once the step-up window has passed.
- Applications on any framework get the states as plain values; existing callers keep compiling and cannot leak a one-factor session.
- Security keys and passkeys slot in as another `FactorKind`, another table, and another adapter crate, behind the same states, lockout, and step-up.

### Negative

- A lost authenticator without recovery codes locks the person out until an administrator reset exists; applications should urge recovery codes at enrollment.
- Step-up costs one factor read on sensitive operations of callers who are not recent `aal2` sessions.
- `AUTH_MFA_KEY` is one more secret to keep; losing it makes every authenticator unusable (people sign in with recovery codes only if those were hashed under a key still configured).

### Neutral

- Microsoft and OpenID Connect accounts are unaffected until the provider options exist.
- `202` sign-in answers are new to clients that turn MFA on; `@rsauth/contracts` tells them apart with `mfaChallengeBodySchema` and the type guard `isMfaChallenge`. The OpenAPI document lists the `202` answer for `POST /auth/login` and `POST /auth/email/verify` whether or not MFA is on.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| `MFA_REQUIRED` as an error carrying the challenge | A credential in an error body, and every caller would have to match an error to continue a successful step |
| Changing `login` to return the outcome enum | Breaks every caller of a released API for a state most applications never see while MFA is off |
| A per-request check that a role requiring MFA has a factor | A database read on every request; enforcement at sign-in plus step-up covers the threat |
| Storing TOTP secrets hashed | TOTP needs the secret itself; encryption with a key outside the database is the best available |
| Binding challenges to the client IP | Breaks phones that switch networks between steps, for little gain over a 256-bit single-use token |
| A fixed-length MFA lock | The password lockout does not slow the second step (a correct password clears it), so a fixed lock lets hundreds of guesses a day through |

## References

- [Issue #11](https://github.com/host39/rsauth/issues/11)
- RFC 6238 (TOTP), RFC 4226 (HOTP), NIST SP 800-63B (authenticator assurance levels)
- [ADR-002](./002-lockout-and-upgrades.md), [ADR-003](./003-sign-in-methods.md), [ADR-004](./004-functions-first.md), [ADR-006](./006-email-sign-in.md), [ADR-007](./007-e2ee-vault.md)
