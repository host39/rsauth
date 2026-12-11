# ADR-013: Built-In SMTP Mailer and Password Recovery by Email

## Status

Accepted. Amends [ADR-006](./006-email-sign-in.md) ("No outbound mail in the library").

## Context

Every application that turns on email sign-in implements the `Mailer` port itself, and in practice they all write the same thing: `lettre` over SMTP with rustls, a sender address, plain text and HTML bodies, and care to keep the SMTP password and the mailed codes out of the logs. Password recovery needs mail too. Writing and reviewing that code in every application is duplicated work and duplicated risk (issue #17).

ADR-006 kept mail out of the library so that applications do not carry a mail stack and credentials they did not ask for, and so that the default features stay free of network crates. Both reasons still hold for applications that bring their own mailer.

Password sign-in had no way back for a person who forgot their password except an administrator's reset. Sign-in is moving to OPAQUE only (ADR-011, issue #31), so the server never sees passwords, and recovery must keep it that way.

## Decision

### SMTP Mailer

- A new adapter crate, `rsauth-smtp`, implements the core `Mailer` port with lettre: the tokio executor, rustls on aws-lc-rs with the hybrid post-quantum key exchange first (ADR-010), and the bundled Mozilla roots. No native TLS, no OpenSSL, no HTTP client. The facade exposes it as `rsauth::smtp` behind the opt-in feature `smtp`, off by default like `microsoft` and `oidc`. The core is unchanged: it only knows the `Mailer` port, and an application keeps its own mailer (a provider's API, a queue) by not turning the feature on.
- Configuration is `AUTH_SMTP_URL` (`smtps://` for TLS, or `smtp://...?tls=required` for STARTTLS), `AUTH_SMTP_FROM`, `AUTH_SMTP_REPLY_TO`, `AUTH_SMTP_TIMEOUT_SECONDS`, and `AUTH_SMTP_CHECK` (connect once at startup), read by `SmtpConfig::parse` into one `ConfigError` that names every bad variable, or built with `SmtpConfig::builder`. A URL that sends in the clear is refused unless `AUTH_SMTP_ALLOW_PLAIN` is set, for a local mail catcher.
- The URL's credentials are never logged: `Debug` prints the scheme and host only, and lettre's errors, which may quote the URL, are not passed on. Failures log `rsauth.mail.send.failed` with the masked recipient.
- A development mode (`AUTH_SMTP_LOG=true`, no URL) logs the recipient, purpose, and subject of each mail instead of sending it, never its code or link (the library never logs secrets), so an application can run without a mail server. It is explicit and warns at startup.
- lettre builds its TLS configuration on the process's default rustls provider when the application installed one, and on aws-lc-rs otherwise. The crate installs no provider.
- `make boundaries` keeps lettre out of every crate but `rsauth-smtp`, and `scripts/check-defaults.sh` keeps it out of the facade's default features.
- The product name the mails show is `AUTH_PRODUCT_NAME` (it was `AUTH_EMAIL_PRODUCT_NAME`; no alias is kept before 1.0).

### Password Recovery by Email

- Recovery is on while `password` and `email` are enabled, and `AUTH_PASSWORD_RECOVERY_URL` names the application's recovery page (password sign-in is OPAQUE only, ADR-011); configuration names `AUTH_PASSWORD_RECOVERY_URL` otherwise. It needs email sign-in because accounts get a verified address only through it (sign-in or an address change), and recovery mails only verified addresses.
- `POST /auth/password/forgot` with an address answers `202` the same for every address, before any work that depends on it, as email sign-in's start does. The delivery mails a code and a link only to an enabled account with a password whose verified address it is. Challenges are email sign-in's (`auth.email_challenges`, purpose `recover`, bound to the account), with its limits per client IP, per mailbox, and per account (recoveries and address changes each with a budget of their own, so a stranger's recoveries never block the owner's address change), its delivery slots, and its keyed hashes.
- `POST /auth/password/reset` with the link's token, or the address and the code, redeems the challenge once and offers the account an OPAQUE enrollment: every session is revoked, the lockout is cleared, and open second-step challenges end. The answer carries the enrollment token, valid for the mail's lifetime, with which the client registers the new password over `/auth/opaque/enroll/start` and `/finish`. The old password keeps working until the enrollment is used, which replaces it; a recovery the person does not finish leaves the account as it was. The server never sees the new password. Wrong codes end a challenge's code but not its link, whose 256-bit token cannot be guessed, so a stranger's guesses cannot cancel the person's mail. A code presented with an unknown address costs the same database work as one with a known address.
- Failed redemptions count against the client IP like wrong passwords. The address must still be the account's verified address when the challenge is redeemed.
- Second factors stay: the next sign-in still asks for one (ADR-008). A reset cannot recover an end-to-end encrypted vault: its data key needs a recovery key or another slot (ADR-007), and a `password` vault slot reads `stale` from then on until the person unlocks with another slot and replaces it ([ADR-016](./016-vault-password-slots.md)).

## Consequences

### Positive

- Applications set a few `AUTH_SMTP_*` variables instead of writing a mailer; the secrets handling and TLS settings are reviewed once.
- People recover a forgotten password without an administrator, and the server still never sees a password.
- Applications without the feature compile no mail crate, and their own mailers keep working.

### Negative

- The library now holds an outbound SMTP client and its credentials when the feature is on.
- The old password keeps working until the new one is registered, so someone who knows it keeps signing in until then; the reset ends their sessions, and the person finishes the enrollment on the same page. A client that loses the enrollment token asks for another mail.
- Recovery depends on email sign-in being enabled, since only it verifies addresses.

### Neutral

- `Mail` keeps the code, link, and purpose on their own, so an application can render its own templates with any mailer.
- The development log mode replaces the example server's hand-written log mailer for applications that use the feature.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| Keep mail out of the library (ADR-006 as it was) | Every application writes the same SMTP code and makes the same mistakes with credentials in logs |
| SMTP in the core or on by default | Forces a mail stack and a C compiler (aws-lc) on applications that do not send mail |
| Recovery sets a classic password from the reset request | The server would see the password; sign-in is moving to OPAQUE only |
| Delete the old password at the reset, as an administrator's reset does | A recovery left unfinished leaves an account with no password, which recovery then never mails again |
| Recovery without email sign-in | No account has a verified address then; address verification would need its own routes |

## References

- [ADR-006: Passwordless Email Sign-In with a Code and a Link](./006-email-sign-in.md)
- [ADR-007: End-to-End Encryption Key Vault](./007-e2ee-vault.md)
- [ADR-008: Two-Factor Authentication](./008-two-factor-authentication.md)
- [ADR-010: Hybrid Post-Quantum TLS for the Outbound Fetches](./010-post-quantum-tls.md)
- [ADR-011: OPAQUE Password Authentication](./011-opaque-password-authentication.md)
- Issue #17 (this decision), #18 (signup approval mails through the same mailer), #31 (OPAQUE only)
