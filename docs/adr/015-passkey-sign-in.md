# ADR-015: Passkey Sign-In and Administrator Reset of Second Factors

## Status

Accepted. Extends [ADR-003](./003-sign-in-methods.md) (sign-in methods) and [ADR-009](./009-security-keys.md) (security keys as a second factor).

## Context

ADR-009 brought security keys and passkeys in as a second factor: a person signs in with a password, then touches a key. Many people now hold passkeys that verify the user themselves (a fingerprint, a face, a PIN) and are discoverable, so the browser can offer them in the username field's autofill (`mediation: "conditional"`) without the site naming an account first. Such a sign-in is phishing resistant and proves two factors at once (something you have, unlocked by something you are or know), so it deserves a session at `aal2` without a password (issue #11, the second phase of ADR-009).

A person who loses every second factor and every recovery code is locked out for good. Applications asked for a way for an administrator to clear another account's second factors, as they can already reset a password.

The method must keep the isolation rules of every sign-in method: while `AUTH_METHODS` does not enable it, there is no service object, no route, and no token check, and a sealed test proves its ports are never called.

## Decision

### Method and Configuration

- A new sign-in method `passkey` in `AUTH_METHODS`. It needs `AUTH_MFA=true` and `AUTH_MFA_WEBAUTHN=true` (and so `AUTH_MFA_KEY` and the relying party settings); configuration names `AUTH_MFA_WEBAUTHN` otherwise. `PasskeyService` exists only while the method is enabled, and a session issued with methods `{passkey}` stops verifying when it is turned off, like every other method's.
- A passkey sign-in gives a session with methods `{passkey}` at `aal2`. It never asks for a second step: the key already verified the user. Such a session counts as covered by two-factor authentication, so it can manage factors and step up with a key or a code like a password session that took the second step.

### Registration: Reuse the Security Key Routes

- Sign-in passkeys are registered through the existing security key registration of ADR-009, with a `passkey` flag on the begin and finish requests (`MfaService::register_options` and `register` take it as a plain `bool`). With the flag, the options require a resident key (`residentKey: "required"`, `requireResidentKey: true`) and user verification, the attestation must carry the user verification flag, and a client that reports `credProps.rk == false` is refused. The key is stored with `sign_in` set and the default label "Passkey".
- The flag is refused while the method is off (`METHOD_DISABLED`) and during an enrollment challenge (the two-factor setup a policy forces before the first session), so a sign-in key is only ever added from a full session.
- Keys registered before, or without the flag, stay second factors only. To use such a key for sign-in, a person removes it and registers it again: `excludeCredentials` lists every key of the account, so a browser will not create a second credential on the same authenticator meanwhile.
- One table, `auth.passkeys`, holds both kinds, with a `sign_in` column (default `false`). Every sign-in key is also a second factor, so a password sign-in of an account that has one asks for the second step, and removing the last factor follows ADR-008's rules.

### User Handle

- The user handle of a new key is `HMAC-SHA256(HMAC-SHA256(AUTH_MFA_KEY, "rsauth.passkey.handle"), user id)`, 32 bytes. It is deterministic, so every key of an account shares one handle (authenticators replace a credential with the same relying party and handle rather than piling them up) and nothing new is stored or raced. It is never the user id or the username, so a handle that leaks from an authenticator names no account.
- Each key keeps the handle it was created with in its row, and the sign-in compares the assertion's handle with that stored one, never recomputes it. Keys from before this change carry the user id bytes and keep working as second factors. Rotating `AUTH_MFA_KEY` changes the handle of keys created afterwards only.

### Sign-In Ceremony

- `POST /auth/passkey/begin` stores a ceremony in a new table, `auth.passkey_challenges`: the SHA-256 hash of a random token, a random 32-byte challenge, and an expiry 5 minutes ahead. It belongs to no account. The answer holds the token and options for `navigator.credentials.get` with an empty `allowCredentials` and `userVerification: "required"`, so it is the same for everyone and works with conditional mediation.
- `POST /auth/passkey/finish` with the token and the assertion takes the ceremony once (`DELETE ... RETURNING`; a second use, an expired one, or a token from another ceremony is refused), finds the key by credential id, which must have `sign_in`, and checks the assertion with the `PasskeyVerifier` of ADR-009 under these rules: user verification required, the user handle present and equal to the stored one, the signature counter rising once the key has counted, and the backup eligibility flag unchanged since registration (the backup state flag may change). `AuthService::purge` deletes expired ceremonies.
- The ceremony lives in its own table rather than in `auth.webauthn_challenges`, whose rows belong to an account and a session or second-step challenge; a usernameless ceremony has neither until it ends.

### Lockout and Rate Limits

- `begin` and `finish` are admitted by the per-IP `LoginGuard` that password sign-in uses. Failures before an account is known (bad or used token, unknown credential, a key without `sign_in`) count against the client IP, answer `PASSKEY_REJECTED` (401), and log `rsauth.passkey.rejected` with a reason and the IP, never the credential id or the token.
- A failed assertion of a known sign-in key counts against the IP and toward the account's second-step lockout of ADR-008 (`MFA_LOCKED`), which also refuses a correct assertion while it lasts. The password lockout does not apply: a passkey cannot be guessed, and a stranger's wrong passwords should not block the owner's key.

### Account States

- A disabled account is refused (`FORBIDDEN`) only after a valid assertion, so the answer reveals nothing about accounts to someone without the key; the account is read again after the session is created, and the session is withdrawn if it was disabled meanwhile.
- A pending account cannot register a key (pending principals manage no factors), and if one has a sign-in key it signs in with a pending principal, as with a password.

### Vault PRF

- The server's options carry no PRF extension and the server keeps refusing PRF results (ADR-012): the finish request rejects a credential that reports them. A client may add `extensions.prf.eval` to the options before calling the browser and keep the output to itself. `evalByCredential` needs `allowCredentials`, which a usernameless ceremony leaves empty, so a one-touch sign-in and vault unlock needs a salt the client already knows (one per relying party, not per slot).

### Administrator Reset of Second Factors

- `AUTH_MFA_ADMIN_RESET` (default `false`) lets an administrator clear another account's second factors with `MfaService::reset` (`DELETE /admin/users/{id}/mfa`, mounted only while the setting is on). The caller must be an active administrator with a fresh step-up, like every administrator write; an administrator cannot reset their own account.
- One transaction under the account's factor lock deletes its authenticator app, security keys and passkeys, recovery codes, open second-step challenges, ceremonies, and failure counts; then every session of the account is revoked. The reset logs `rsauth.mfa.admin-reset` at warning level with the actor, the account, and the counts, never a secret. Vault slots stay: the vault's data key cannot be recovered by the server (ADR-007).

## Consequences

### Positive

- People sign in with one touch and no username, phishing resistant, at `aal2`.
- No new registration routes, ports, or verifier: the method reuses ADR-009's ceremony, storage, verifier, and lockout, so the new attack surface is two public routes and one table.
- The user handle needs no storage and no migration of existing keys, and names no account.
- Administrators can recover a locked-out person without database access, with the reset logged and opt-in.

### Negative

- Someone who knows a sign-in key's credential id can lock that account's second step for a while by sending bad assertions, as at the second step today. Credential ids are not secret but are not public either; the per-IP limit slows this down.
- Existing security keys must be removed and registered again to sign in with them.
- A rotation of `AUTH_MFA_KEY` gives new keys of an account a handle different from older ones; authenticators then keep both credentials.
- A reset leaves the person with a password only, so the account is as strong as that password until they register a factor again.

### Neutral

- Passkey sign-in depends on two-factor authentication being on, because it shares its key storage and lockout.
- A sign-in key is also a second factor for password sign-in.

## Alternatives Considered

| Alternative | Why rejected |
| --- | --- |
| Separate passkey table and registration routes | Duplicates ADR-009's ceremony, storage, and verifier; two lists of keys for people to manage; more code to secure |
| Promote existing second-factor keys to sign-in keys | They may not be discoverable or verify the user; the server cannot tell from the stored data |
| Random user handle stored per account | A new column and a race on the first key; the derived handle gives the same properties without storage |
| User id as the user handle (as ADR-009 did) | The handle leaks from the authenticator and names the account |
| Ceremony in `auth.webauthn_challenges` | Its rows belong to an account; a usernameless ceremony has none until it ends |
| Ceremony in a signed client cookie or token | Needs single use anyway, so it needs server state; one table is simpler |
| Passkey failures only per IP | A distributed attacker with a credential id would face no account limit; reusing the second-step lockout keeps one rule |
| Admin reset on by default | It lets one administrator account strip a person's factors; applications opt in |

## References

- [ADR-003: Sign-In Methods](./003-sign-in-methods.md)
- [ADR-007: End-to-End Encryption Key Vault](./007-e2ee-vault.md)
- [ADR-008: Two-Factor Authentication](./008-two-factor-authentication.md)
- [ADR-009: Security Keys and Passkeys as a Second Factor](./009-security-keys.md)
- [ADR-012: Security Keys and Passkeys as Vault Slots](./012-vault-security-keys.md)
- [WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/)
- Issue #11
