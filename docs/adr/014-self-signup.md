# ADR-014: Self-Signup With Administrator Approval

## Status

Accepted. Builds on the pending accounts of [ADR-003](./003-sign-in-methods.md) and [ADR-005](./005-openid-connect.md) and the mailer of [ADR-013](./013-smtp-mailer.md).

## Context

Applications that use RsAuth want people to ask for an account themselves and an administrator to let them in from an email, the same way for every sign-in method (issue #18). Pending accounts already existed for OpenID Connect, Microsoft, and email sign-in, but password registration was either closed or open, a pending account could not say who it was, nobody was told about it, approval needed the administration API, there was no reject, and the person was never told the outcome.

## Decision

- **Registration modes.** `AUTH_REGISTRATION` is `off`, `pending`, or `open`, the same values as `AUTH_EMAIL_NEW_ACCOUNTS` (one `Signups` type). With `pending`, password registration (OPAQUE, the only password protocol since [ADR-011](./011-opaque-password-authentication.md)) creates a plain account that waits for approval and signs it in to a pending session. The first account is still the active administrator. The boolean `AUTH_REGISTRATION_OPEN` is removed (no compatibility shims before 1.0.0).
- **The request is what notifies.** A pending account of any method sends `POST /auth/signup` with an optional contact address and a note (at most 1000 characters). That stores one `auth.signup_requests` row per account and mails the administrators. Creating a pending account alone mails nobody, so the method services stay untouched and an account that never asks waits silently in the administrators' list. Sending again replaces the request and its links.
- **Who is told.** Every active administrator with a verified address, or the addresses in `AUTH_SIGNUP_NOTIFY`. Requests are limited per client IP (`AUTH_SIGNUP_IP_PER_HOUR`, 3) and mails in all (`AUTH_SIGNUP_PER_HOUR`, 20); over the total the request is stored but not mailed.
- **Approve and reject links.** Each request has two random 256-bit tokens, one per verdict, stored only as SHA-256 hashes, valid for `AUTH_SIGNUP_TTL_DAYS` (7). The links open the application's page (`AUTH_SIGNUP_LINK_URL`, token in the fragment), which reads the request with `POST /auth/signup/review` (spends nothing, so mail scanners that open links change nothing) and POSTs the token to `POST /auth/signup/decide` when the administrator presses a button. Deleting the request is what spends a token, so both links of a request die together and of two concurrent decisions one wins.
- **Always a signed-in administrator.** Review and decision always need a signed-in active administrator; there is no token-only mode. Access to an administrator's mailbox alone should not let anyone in, and with single sign-on the extra sign-in is usually one click.
- **Reject deletes.** Rejecting deletes the pending account (and its request). There is no cool-down record: the same person can ask again, and an administrator who wants to stop that disables the account instead of rejecting it. `POST /admin/users/{id}/reject` and `AuthService::reject` refuse accounts that are not pending.
- **The person is told.** After a decision (link or administration API, while signup is on) the person gets a short mail at the request's address, or the account's verified address. A typed address is shown to the administrator as not verified before they decide.
- **Authelia.** Authelia keeps its users in a users file or LDAP and, as far as its current documentation shows, has no self-registration. Approval works unchanged for people who already have an Authelia user (`oidc`, pending on first sign-in). For new people the recommended setup is `oidc` plus `email` with `AUTH_EMAIL_NEW_ACCOUNTS=pending`: they sign up with a magic link, ask, and are approved; RsAuth stores no password for them. Creating users in Authelia's backend on approval would put identity-provider write access into RsAuth and is left to a separate issue.

## Consequences

### Positive

- Every method gets the same request, mail, and decision flow by configuration; applications build two small pages (the "waiting for approval" form and the decision page).
- Tokens are single use, hashed, and expiring; links in mail never act on their own.

### Negative

- A pending account that never sends its request notifies nobody; applications should show the request form right after a pending sign-up.
- Mail needs a `Mailer` even on servers without email sign-in.

### Neutral

- Signup storage is a new expand-only table; earlier releases ignore it.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| Mail on every pending account creation | Touches every method service and mails before the person said who they are |
| Token alone, by default or as an opt-in | Mailbox access alone would create accounts; the owner chose an administrator session always |
| Keep rejected accounts as a cool-down record | More state for little gain; disabling covers it |
| HMAC (`AUTH_EMAIL_SECRET`) for the tokens | 256-bit random tokens need no key, and signup must work without email sign-in |

## References

- [ADR-003](./003-sign-in-methods.md), [ADR-005](./005-openid-connect.md), [ADR-006](./006-email-sign-in.md), [ADR-013](./013-smtp-mailer.md)
- Authelia user management discussion: <https://github.com/authelia/authelia/discussions/7797>
