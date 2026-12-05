# ADR-006: Passwordless Email Sign-In with a Code and a Link

## Status

Accepted

## Context

Some applications want sign-in without passwords and without an identity provider: the person types an email address and proves they can read mail sent there. Two familiar forms exist, and each has a weakness the other does not (issue #4):

- **A one-time code** typed back into the application works across devices (mail read on the phone, sign-in on the laptop) and in native and Tauri apps, and mail scanners cannot consume it. It is short, so guessing needs strict attempt limits and a short lifetime.
- **A magic link** is one click, and its token is long enough that guessing is not practical. Mail security scanners fetch links before the person sees them, so a link that signs in on `GET` gets burned (or, worse, signs the scanner in). A link signs in the device that opens it, which may not be the one that asked.

The forces besides those:

- **No outbound mail in the library.** RsAuth makes no outbound calls except the provider key fetches, adds no HTTP client, and has no business choosing an SMTP server or a mail provider.
- **No HTML.** RsAuth is functions first ([ADR-004](./004-functions-first.md)) and serves JSON routes only; it cannot host the page a link opens.
- **Enumeration.** Neither the request for a code nor the redemption may tell a stranger whether an address has an account, by answer or by timing.
- **Method isolation and sessions.** As with every method ([ADR-003](./003-sign-in-methods.md)), a method that is off has no service, no routes, and its sessions stop verifying. OpenID Connect introduced a shared `SessionService` ([ADR-005](./005-openid-connect.md)); email sign-in ends in the same kind of session.
- **Brute force.** Password sign-in has a persisted lockout and per-IP limits (`LoginGuard`, `RateLimiter`, [ADR-002](./002-lockout-and-upgrades.md)); email sign-in needs the same bounds per address and per client IP, for sending and for redeeming.
- **Accounts.** Password accounts have no email today. An account must never be selected by an address nobody proved they control.

## Decision

### One Challenge, Two Ways to Redeem It

- A new sign-in method `email` (`AUTH_METHODS`), with its own `EmailService`, built only while it is enabled.
- `POST /auth/email/start` `{ email }` (or `EmailService::start`) creates one **challenge** and mails it: an **8-character code** and a **link** carrying a 256-bit token. Either one redeems the challenge, exactly once: `POST /auth/email/verify` `{ email, code }` or `{ token }` answers with a normal RsAuth session (`methods` `{email}`), the same body as password sign-in.
- **Code:** 8 characters from the Crockford base32 alphabet (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`: no `I`, `L`, `O`, `U`), 40 bits, shown as `ABCD-EFGH`. Input ignores letter case, spaces, and hyphens, and reads `O` as `0` and `I` and `L` as `1`. Six digits (20 bits) were rejected: with the attempt and sending limits below, a patient attacker gets about 25 guesses per address per hour, which against a million codes adds up within months; against 2^40 it does not within any useful time. Letters cost a little typing comfort on phones, which the grouping and the lenient reading make up for.
- **Token:** 32 random bytes from the same `TokenIssuer` as session tokens (43 base64url characters).
- **Storage:** only SHA-256 hashes. The code hash covers the address (or, for an address change, the account id) as well as the code, so one precomputed table does not serve every challenge. The code itself is short enough that whoever reads the database can recover it by brute force within its lifetime; reading the database already gives worse powers, and the lifetime is short.
- **Lifetime:** 15 minutes by default (`AUTH_EMAIL_TTL_MINUTES`, 1 to 60), for code and link alike. Redeemed, superseded, and expired challenges never work again.
- **Attempts:** 5 wrong codes end the challenge (builder setting `max_attempts`), including its link: someone is guessing, and a new mail is cheap. Codes are compared in constant time in the core (`Challenge::attempt`, a rule every repository applies inside its transaction); tokens are found by their hash, as session tokens are.
- **One open challenge per address:** a new challenge supersedes the address's earlier ones, so only the newest mail works.

### Sending Mail

- A `Mailer` port in the core, which the application implements with whatever it uses (SMTP with `lettre`, a provider's API, a queue): `async fn send(&self, mail: &Mail) -> AuthResult<()>`. `Mail` holds the recipient, subject, plain text, and HTML, and also the code and link on their own for applications that render their own template. RsAuth never sends mail itself and adds no mail or HTTP crate.
- The text is generic: no application names. It names the product only when `AUTH_EMAIL_PRODUCT_NAME` is set, and the link goes to `AUTH_EMAIL_LINK_URL` with `#token=<token>` appended as a fragment: browsers never send fragments to servers, so the token stays out of access, proxy, and CDN logs and out of `Referer`.

### The Link and Mail Scanners

- RsAuth serves no HTML. The link points at a page of the application (for example `https://app.example/auth/email#token=...`). The page shows a button ("Continue signing in"), and only pressing it POSTs the token to `/auth/email/verify`. A scanner that fetches the link gets a page and consumes nothing; the token is redeemed only by `POST`, never by `GET`. The page should not POST on load (scanners that run scripts would), should send `Referrer-Policy: no-referrer`, and should read the token from `location.hash` and drop it from the address bar (`history.replaceState`).
- **Cross-device behaviour.** The code signs in the device it is typed on, usually the one that asked, wherever the mail was read. The link signs in the device that opens it. Opening the link elsewhere consumes the challenge, so the code then fails on the first device; the person types the code instead of clicking when they want the first device signed in. Approving a waiting device from the link (a polling flow) is left for later.

### Enumeration Resistance

- `start` answers `202` with the same body whether or not the address has an account, whether or not mail was sent, and whether or not the per-address limit held it back. The answer comes before any work that depends on the address: the service validates the input and checks the client's limits, then returns a `Delivery`, and the work that reads accounts and calls the mailer runs after the answer. The axum route spawns it; applications on other frameworks do the same (`tokio::spawn(delivery.send())`). At most 256 deliveries exist at once, so a flood of starts cannot pile up tasks behind a slow mailer; over that, starts answer `429` for every address alike.
- A challenge row is written for every address, also when no mail goes out (no account and new accounts off, or a disabled account), so the per-address limit and the redemption path behave the same for every address.
- Every failed redemption (wrong code, no challenge, expired, superseded, used, too many attempts, unknown token) is the same error: `401 INVALID_CODE`, "The code or link is invalid or has expired. Request a new one." What happens after a valid code (an account is created, or sign-ups are closed) is shown only to someone who proved they read the mail.

### Rate Limits and Lockout

| What | Per address | Per client IP |
| --- | --- | --- |
| Start | `AUTH_EMAIL_PER_HOUR` challenges per hour (default 5), counted in the database across instances; over it, no new challenge and no mail, with the same answer | `AUTH_EMAIL_IP_PER_HOUR` starts per hour (default 30, a `RateLimiter`), `429` over it; plus the public route limit (`AUTH_RATE_LIMIT_PER_MINUTE`) |
| Verify | 5 wrong codes per challenge, so at most 25 wrong codes per hour with the default sending limit, persisted | Failed redemptions count toward `AUTH_IP_FAILURE_LIMIT` (`LoginGuard::admit`, as wrong passwords do), `429` over it; plus the public route limit |

The password lockout of an account is not touched by email sign-in: wrong codes are bounded by the challenge, and locking someone's password sign-in because a stranger typed codes would only add a denial of service.

### Accounts and Linking

- `auth.users` gains an optional `email` with `email_verified_at`, unique case-insensitively among verified addresses. Addresses are stored lowercase and must be ASCII (internationalized domains in their `xn--` form); non-ASCII local parts are refused, so no two spellings can map to one key.
- Email sign-in finds the account whose **verified** email is the address. Any account with a verified email can sign in by email, including a password account. An unverified email never selects an account.
- A signed-in person adds or changes their address with `POST /auth/email/change` `{ email }` and `POST /auth/email/confirm` `{ code }` (a challenge with purpose `change`, bound to the account, code only); the address counts as verified once confirmed. The previous verified address, if any, then gets a notice of the change (generic text, the new address masked, no code or link), so a change made with a stolen session does not go unnoticed. An address another account has verified fails at confirmation with `409 EMAIL_TAKEN`, which only someone who read the mail learns.
- **New accounts** (`AUTH_EMAIL_NEW_ACCOUNTS`): `off` (default) mails only addresses of existing accounts, like closed password registration; `pending` creates a pending account on the first redemption, like provider sign-in; `open` creates an active one, like open registration. The username comes from the address's local part (then numbered and random suffixes while taken), the display name from the local part. New accounts have role `user`.
- **First administrator.** No email sign-in creates an administrator. `POST /auth/email/setup` with the setup token, while no active administrator exists, makes the caller (signed in by email, pending too) the first one, under the same lock as the other setup paths.

### Logging

Codes, tokens, links, and mail bodies are never logged; addresses only masked (`j***@example.com`). `Mail` and `Email` redact themselves in `Debug`.

## Consequences

### Positive

- One mail serves people who type and people who click, on any device, and native apps can ignore the link.
- Mail stays the application's: its provider, its templates if it wants, its queue.
- Sessions, revocation, and administration work as for the other methods.

### Negative

- Whoever controls a mailbox controls every account verified with it; mail security is now account security.
- The application must host the link page and implement `Mailer`.
- The per-address sending limit lets a stranger use up someone's mails for an hour (5 by default). The per-IP limit bounds how many addresses one client can do this to.
- Responses do not tell a person that the mail was held back by the limit or that the address has no account; the sign-in screen should say "If an account exists, a code is on its way."

### Neutral

- One migration adds two nullable columns to `auth.users` and the table `auth.email_challenges` (expand only).
- Removing an address, admin-set addresses, and approving another device from the link are later work.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| Code only | Loses the one-click path most people expect from a sign-in mail |
| Link only | Breaks with mail scanners unless confirmed, signs in the wrong device when mail is read elsewhere, awkward in native apps |
| Six-digit codes | Too few codes for the attempt budget an attacker gets over months |
| Sign in on `GET` of the link | Scanners consume it, and RsAuth would have to serve HTML |
| RsAuth sends mail (SMTP client in the library) | Adds a mail stack and credentials to every application, against the no-outbound-calls rule |
| Link accounts by any email field | An address nobody verified could hand over an account |
| Distinct errors for expired, used, and wrong codes | Tells a stranger whether a challenge exists for an address, so whether it has an account |

## References

- [ADR-002: Brute-Force Protection and Upgrade Policy](./002-lockout-and-upgrades.md)
- [ADR-003: Sign-In Methods Chosen at Startup](./003-sign-in-methods.md)
- [ADR-004: Functions First](./004-functions-first.md)
- [ADR-005: OpenID Connect Sign-In](./005-openid-connect.md)
- [Integration guide: Email Sign-In](../integration.md#13-email-sign-in)
- NIST SP 800-63B (out-of-band authenticators, rate limiting), OWASP Authentication Cheat Sheet (account enumeration)
