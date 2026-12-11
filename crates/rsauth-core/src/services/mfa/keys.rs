//! Security keys and passkeys as a second factor (ADR-009): the ceremonies of `MfaService`
//! (options for the browser, registration, the checks of an assertion inside the lockout) and
//! the changes of the keys. Every call here needs `AUTH_MFA_WEBAUTHN`; while it is off they fail
//! with `MethodDisabled` before touching a port. Registration also registers sign-in passkeys
//! while `passkey` is in `AUTH_METHODS` (ADR-015), and checks the assertions of passkey sign-in,
//! whose failures count toward the same lockout only once the signature verifies.

#[cfg(test)]
pub(crate) mod tests;

use chrono::TimeDelta;

use crate::entities::{
    ALGORITHMS, Added, Assertion, Attestation, Ceremony, CeremonyPurpose, CreationOptions,
    Expectation, KeyDescriptor, MAX_PASSKEYS, MfaPurpose, Passkey, Principal, Removal,
    RequestOptions, User, Verified,
};
use crate::error::{AuthError, AuthResult};
use crate::services::inputs::{MfaProof, SignedIn};
use crate::services::mfa::{Binding, Check, Keys, MfaService, reject};
use crate::values::{AuthMethod, ClientInfo, FactorKind, Label, PasskeyId, UserId, same};

/// How long a ceremony stays open; also the `timeout` the browser gets.
const CEREMONY: TimeDelta = TimeDelta::minutes(5);
/// The label of a key registered without one.
const DEFAULT_LABEL: &str = "Security key";
/// Second-factor ceremonies prefer user verification but do not require it: the password was
/// the first factor. The flag is recorded in the log. Sign-in passkeys require it (ADR-015).
const USER_VERIFICATION: bool = false;
/// The label of a sign-in passkey registered without one.
const PASSKEY_LABEL: &str = "Passkey";
/// What the user handle of an account is derived from (HMAC-SHA256 under `AUTH_MFA_KEY`).
const HANDLE_LABEL: &[u8] = b"rsauth.passkey.handle";

impl MfaService {
    /// The security key ports, or `MethodDisabled` while security keys are off.
    fn keys(&self) -> AuthResult<&Keys> {
        self.keys
            .as_ref()
            .ok_or(AuthError::MethodDisabled { method: "webauthn" })
    }

    /// Whether security keys are a second factor on this server (`AUTH_MFA_WEBAUTHN`).
    pub fn webauthn(&self) -> bool {
        self.keys.is_some()
    }

    /// Starts the second step of a sign-in with a security key: the options for
    /// `navigator.credentials.get`, limited to the account's keys. Finish with
    /// [`MfaService::verify`] and the assertion. `InvalidCode` for an unknown, expired, or spent
    /// challenge (counted against the client's IP), `NotFound` (`Security key`) when the account
    /// has none.
    pub async fn sign_in_options(
        &self,
        challenge: &str,
        client: &ClientInfo,
    ) -> AuthResult<RequestOptions> {
        let keys = self.keys()?;
        let slot = self.guard.admit(client)?;
        let Some((hash, challenge)) = self.open(challenge, MfaPurpose::Verify).await? else {
            return Err(reject(slot, client));
        };
        drop(slot);
        self.request(
            keys,
            challenge.user_id,
            CeremonyPurpose::Verify,
            Binding::Challenge(&hash),
        )
        .await
    }

    /// Starts a step-up, or the fresh second factor of a change, with a security key: the
    /// options for `navigator.credentials.get`. Pass the assertion to [`MfaService::step_up`],
    /// or as the proof of [`MfaService::remove`], [`MfaService::generate`],
    /// [`MfaService::clear`], or [`MfaService::remove_key`]. `Forbidden` without a session of a
    /// covered method, `NotFound` (`Security key`) without a key.
    pub async fn step_up_options(&self, principal: &Principal) -> AuthResult<RequestOptions> {
        let keys = self.keys()?;
        let session = self.own(principal)?;
        self.request(
            keys,
            principal.user_id,
            CeremonyPurpose::StepUp,
            Binding::Session(session),
        )
        .await
    }

    /// Whether keys can be registered as sign-in passkeys (`passkey` in `AUTH_METHODS`).
    pub fn passkeys_sign_in(&self) -> bool {
        self.keys.is_some() && self.passkey
    }

    /// Starts registering a security key for the caller: the options for
    /// `navigator.credentials.create`. Needs what [`MfaService::begin`] needs (a step-up while
    /// the account has a primary factor, otherwise a recent sign-in). `Validation` on
    /// `credential` when the account holds 10 keys. With `passkey`, the key is a sign-in passkey
    /// (ADR-015): the options require a discoverable credential and user verification;
    /// `MethodDisabled` while `passkey` is not in `AUTH_METHODS`.
    pub async fn register_options(
        &self,
        principal: &Principal,
        passkey: bool,
    ) -> AuthResult<CreationOptions> {
        let keys = self.keys()?;
        self.sign_in_allowed(passkey)?;
        let session = self.own(principal)?;
        let user = self.admit(principal).await?;
        self.creation(keys, &user, Binding::Session(session), passkey)
            .await
    }

    /// Finishes registering a security key for the caller with the browser's response to
    /// [`MfaService::register_options`]. The key becomes a factor, the caller's other sessions
    /// and open challenges are revoked, and the current session becomes `aal2`. `label` is
    /// trimmed (default "Security key", or "Passkey"). `InvalidCode` when the ceremony is spent
    /// or expired or the response does not verify; `FactorExists` when the credential is
    /// registered already. With `passkey`, the key is a sign-in passkey (ADR-015): the response
    /// must show user verification and must not report a credential that is not discoverable
    /// (`InvalidCode` otherwise); `MethodDisabled` while `passkey` is not in `AUTH_METHODS`.
    pub async fn register(
        &self,
        principal: &Principal,
        response: &Attestation,
        label: Option<&str>,
        passkey: bool,
    ) -> AuthResult<Passkey> {
        let keys = self.keys()?;
        self.sign_in_allowed(passkey)?;
        let session = self.own(principal)?;
        let user = self.admit(principal).await?;
        let label = label_text(label, passkey)?;
        let binding = Binding::Session(session);
        let Some(ceremony) = keys
            .repo
            .take(
                user.id,
                CeremonyPurpose::Register,
                &binding.bytes(),
                self.clock.now(),
            )
            .await?
        else {
            return Err(AuthError::InvalidCode);
        };
        let key = self.attest(keys, &user, &ceremony, response, label, passkey)?;
        match keys.repo.add(&key, MAX_PASSKEYS, None).await? {
            Added::Added => {}
            other => return Err(refusal(other)),
        }
        let revoked = self.revoke(user.id, Some(session)).await?;
        self.repo
            .step_up(user.id, session, AuthMethod::WebAuthn, self.clock.now())
            .await?;
        tracing::info!(
            user_id = %user.id,
            factor = %FactorKind::WebAuthn,
            sign_in = key.sign_in,
            revoked,
            "rsauth.mfa.enrolled"
        );
        Ok(key)
    }

    /// Starts registering a security key with the challenge of an enrollment step (a role that
    /// requires two-factor authentication, nothing enrolled yet): the options for
    /// `navigator.credentials.create`. Errors as for [`MfaService::enroll`].
    pub async fn enroll_options(
        &self,
        challenge: &str,
        client: &ClientInfo,
    ) -> AuthResult<CreationOptions> {
        let keys = self.keys()?;
        let slot = self.guard.admit(client)?;
        let Some((hash, challenge)) = self.open(challenge, MfaPurpose::Enroll).await? else {
            return Err(reject(slot, client));
        };
        drop(slot);
        let user = self
            .users
            .get(challenge.user_id)
            .await?
            .ok_or(AuthError::InvalidCode)?;
        self.creation(keys, &user, Binding::Challenge(&hash), false)
            .await
    }

    /// Finishes an enrollment challenge with a security key: the browser's response to
    /// [`MfaService::enroll_options`]. The sign-in checks (a disabled account, a password changed
    /// since the challenge) run first, and the key is stored and the challenge consumed in one
    /// transaction, which also refuses when the account has a primary factor by now, so a spent,
    /// expired, or revoked challenge never plants a key. Every session and challenge of the
    /// account is revoked, and the answer is an `aal2` session. The sign-in checks run again
    /// after the key is stored and once more after the session is, so a change that lands
    /// meanwhile leaves no session.
    pub async fn enroll_key(
        &self,
        challenge: &str,
        response: &Attestation,
        label: Option<&str>,
        client: &ClientInfo,
    ) -> AuthResult<SignedIn> {
        let keys = self.keys()?;
        let slot = self.guard.admit(client)?;
        let Some((hash, challenge)) = self.open(challenge, MfaPurpose::Enroll).await? else {
            return Err(reject(slot, client));
        };
        let user = self.vet(&challenge).await?;
        let label = label_text(label, false)?;
        let binding = Binding::Challenge(&hash);
        let Some(ceremony) = keys
            .repo
            .take(
                user.id,
                CeremonyPurpose::Register,
                &binding.bytes(),
                self.clock.now(),
            )
            .await?
        else {
            return Err(reject(slot, client));
        };
        let Ok(key) = self.attest(keys, &user, &ceremony, response, label, false) else {
            return Err(reject(slot, client));
        };
        match keys.repo.add(&key, MAX_PASSKEYS, Some(&hash)).await? {
            Added::Added => drop(slot),
            Added::Spent => return Err(reject(slot, client)),
            other => return Err(refusal(other)),
        }
        // A change that landed meanwhile still keeps the session from being issued.
        let user = self.vet(&challenge).await?;
        let revoked = self.revoke(user.id, None).await?;
        tracing::info!(
            user_id = %user.id,
            factor = %FactorKind::WebAuthn,
            revoked,
            "rsauth.mfa.enrolled"
        );
        let methods = vec![challenge.method, AuthMethod::WebAuthn];
        self.establish(user, &challenge, methods, client).await
    }

    /// The caller's security keys, oldest first. `Forbidden` without a session of a covered
    /// method.
    pub async fn passkeys(&self, principal: &Principal) -> AuthResult<Vec<Passkey>> {
        let keys = self.keys()?;
        self.own(principal)?;
        keys.repo.list(principal.user_id).await
    }

    /// Renames one of the caller's keys (`label` trimmed, 1 to 64 characters). Needs a step-up;
    /// `NotFound` (`Security key`) for a key the caller does not hold.
    pub async fn rename(
        &self,
        principal: &Principal,
        id: PasskeyId,
        label: &str,
    ) -> AuthResult<()> {
        let keys = self.keys()?;
        self.own(principal)?;
        self.step.check(principal).await?;
        let label = label_text(Some(label), false)?;
        if keys.repo.rename(principal.user_id, id, &label).await? {
            Ok(())
        } else {
            Err(AuthError::not_found("Security key"))
        }
    }

    /// Removes one of the caller's keys (and the recovery codes, when no primary factor
    /// remains), and revokes the caller's other sessions and open challenges. Needs a step-up
    /// and a fresh `proof`, as [`MfaService::remove`]. `LastFactor` while the caller's role
    /// requires MFA and this is the last primary factor; `NotFound` (`Security key`) for a key
    /// the caller does not hold.
    pub async fn remove_key<'a>(
        &self,
        principal: &Principal,
        id: PasskeyId,
        proof: impl Into<MfaProof<'a>>,
        client: &ClientInfo,
    ) -> AuthResult<()> {
        let keys = self.keys()?;
        let (user, session) = self.change(principal).await?;
        let held = keys.repo.list(user.id).await?;
        if !held.iter().any(|key| key.id == id) {
            return Err(AuthError::not_found("Security key"));
        }
        let keep = self.config.requires(user.role);
        if keep && self.repo.factors(user.id).await?.primary() <= 1 {
            return Err(AuthError::LastFactor);
        }
        let slot = self.guard.admit(client)?;
        self.prove(user.id, proof.into(), Self::fresh(session), slot, client)
            .await?;
        match keys.repo.remove(user.id, id, keep).await? {
            Removal::Removed => {}
            Removal::Last => return Err(AuthError::LastFactor),
            _ => return Err(AuthError::not_found("Security key")),
        }
        let revoked = self.revoke(user.id, Some(session)).await?;
        tracing::info!(
            user_id = %user.id,
            factor = %FactorKind::WebAuthn,
            revoked,
            "rsauth.mfa.removed"
        );
        Ok(())
    }

    /// Prepares an assertion check: takes the ceremony it answers (`None` when none is open)
    /// and finds the key among the account's ([`Check::Nothing`] for a credential the account
    /// does not hold, which counts as a wrong factor).
    pub(crate) async fn prepare_key<'a>(
        &self,
        user: UserId,
        assertion: &'a Assertion,
        purpose: CeremonyPurpose,
        binding: Binding<'_>,
    ) -> AuthResult<Option<Check<'a>>> {
        let keys = self.keys()?;
        let Some(ceremony) = keys
            .repo
            .take(user, purpose, &binding.bytes(), self.clock.now())
            .await?
        else {
            return Ok(None);
        };
        let held = keys.repo.list(user).await?;
        let Some(key) = held
            .into_iter()
            .find(|key| key.credential_id == assertion.credential_id)
        else {
            tracing::warn!(user_id = %user, reason = "unknown-credential", "rsauth.mfa.webauthn.rejected");
            return Ok(Some(Check::Nothing));
        };
        Ok(Some(Check::Key {
            key: Box::new(key),
            challenge: ceremony.challenge,
            assertion,
        }))
    }

    /// Checks the assertion of a passkey sign-in (ADR-015): `key` is the sign-in passkey the
    /// assertion names and `challenge` the one of the ceremony it answers. Returns whether it
    /// passed, and records the use when it did.
    ///
    /// The signature is checked first, with nothing written. An assertion whose signature does
    /// not verify proves nothing about the account (anyone can name a credential id), so it
    /// leaves the account's second-step lockout alone; the caller counts it against the client
    /// only. Once the signature verifies, the rules the core keeps (user verification from the
    /// signed flags, the user handle, the backup eligibility, the signature counter) run, and a
    /// failure of one counts toward the account's second-step lockout, since only the key
    /// itself or a clone of it can produce it. The lockout never refuses an assertion that
    /// passes: a stranger's failures must not keep the owner's key out.
    pub(crate) async fn sign_in_key(
        &self,
        key: &Passkey,
        challenge: &[u8],
        assertion: &Assertion,
    ) -> AuthResult<bool> {
        let keys = self.keys()?;
        // User verification is read from the signed flags below, after the signature, so a
        // forged assertion that omits it still fails on its signature.
        let expected =
            Expectation::new(challenge, keys.config.rp_id(), keys.config.origins(), false);
        let verified = match keys
            .verifier
            .authenticate(&expected, assertion, &key.public_key)
        {
            Ok(verified) => verified,
            Err(reason) => {
                tracing::warn!(user_id = %key.user_id, passkey_id = %key.id, reason = %reason, "rsauth.mfa.webauthn.rejected");
                return Ok(false);
            }
        };
        if !verified.user_verified {
            tracing::warn!(user_id = %key.user_id, passkey_id = %key.id, reason = "verification", "rsauth.mfa.webauthn.rejected");
            self.count(key.user_id).await?;
            return Ok(false);
        }
        if !admits(key, assertion, &verified, true) {
            self.count(key.user_id).await?;
            return Ok(false);
        }
        self.record(keys, key, &verified).await
    }

    /// Checks an assertion of `key` against the ceremony's challenge, then the rules the core
    /// keeps: the user handle, the backup eligibility, and the signature counter (refused when
    /// the stored counter is nonzero and the new one is not higher, a drop to 0 included: a sign
    /// of a cloned authenticator). Records the use atomically, never lowering the stored
    /// counter; `false` for anything refused.
    pub(crate) async fn assert_key(
        &self,
        key: &Passkey,
        challenge: &[u8],
        assertion: &Assertion,
    ) -> AuthResult<bool> {
        let keys = self.keys()?;
        let expected = Expectation::new(
            challenge,
            keys.config.rp_id(),
            keys.config.origins(),
            USER_VERIFICATION,
        );
        let verified = match keys
            .verifier
            .authenticate(&expected, assertion, &key.public_key)
        {
            Ok(verified) if admits(key, assertion, &verified, false) => verified,
            Ok(_) => return Ok(false),
            Err(reason) => {
                tracing::warn!(user_id = %key.user_id, passkey_id = %key.id, reason = %reason, "rsauth.mfa.webauthn.rejected");
                return Ok(false);
            }
        };
        self.record(keys, key, &verified).await
    }

    /// Records the use of `key` after a verified assertion, never lowering the stored counter;
    /// `false` when a concurrent use or a removal came first.
    async fn record(&self, keys: &Keys, key: &Passkey, verified: &Verified) -> AuthResult<bool> {
        let recorded = keys
            .repo
            .used(
                key,
                verified.sign_count.max(key.sign_count),
                verified.backup_state,
                self.clock.now(),
            )
            .await?;
        if recorded {
            tracing::info!(
                user_id = %key.user_id,
                passkey_id = %key.id,
                user_verified = verified.user_verified,
                "rsauth.mfa.webauthn.asserted"
            );
        }
        Ok(recorded)
    }

    /// Opens an assertion ceremony for the account's keys and returns its options.
    async fn request(
        &self,
        keys: &Keys,
        user: UserId,
        purpose: CeremonyPurpose,
        binding: Binding<'_>,
    ) -> AuthResult<RequestOptions> {
        let held = keys.repo.list(user).await?;
        if held.is_empty() {
            return Err(AuthError::not_found("Security key"));
        }
        let ceremony = self.ceremony(user, purpose, binding);
        keys.repo.start(&ceremony).await?;
        Ok(RequestOptions {
            challenge: ceremony.challenge,
            rp_id: keys.config.rp_id().to_owned(),
            allow: held.iter().map(KeyDescriptor::from).collect(),
            user_verification: USER_VERIFICATION,
            timeout_ms: timeout_ms(),
        })
    }

    /// Opens a registration ceremony for `user` and returns its options; with `passkey`, for a
    /// sign-in passkey (a discoverable credential and user verification required).
    async fn creation(
        &self,
        keys: &Keys,
        user: &User,
        binding: Binding<'_>,
        passkey: bool,
    ) -> AuthResult<CreationOptions> {
        let held = keys.repo.list(user.id).await?;
        if held.len() >= MAX_PASSKEYS {
            return Err(full());
        }
        let ceremony = self.ceremony(user.id, CeremonyPurpose::Register, binding);
        keys.repo.start(&ceremony).await?;
        Ok(CreationOptions {
            challenge: ceremony.challenge,
            rp_id: keys.config.rp_id().to_owned(),
            rp_name: keys.config.rp_name().to_owned(),
            user_handle: self.handle(user.id),
            user_name: user.username.as_str().to_owned(),
            display_name: user.display_name.as_str().to_owned(),
            algorithms: ALGORITHMS.to_vec(),
            exclude: held.iter().map(KeyDescriptor::from).collect(),
            user_verification: passkey || USER_VERIFICATION,
            resident_key: passkey,
            timeout_ms: timeout_ms(),
        })
    }

    /// `MethodDisabled` (`passkey`) for a sign-in passkey while passkey sign-in is off.
    fn sign_in_allowed(&self, passkey: bool) -> AuthResult<()> {
        if passkey && !self.passkey {
            return Err(AuthError::MethodDisabled { method: "passkey" });
        }
        Ok(())
    }

    /// The WebAuthn user handle of an account (ADR-015): HMAC-SHA256 of its id under a key
    /// derived from `AUTH_MFA_KEY`. Stable across the account's keys, unlinkable to the account
    /// without the server key, free of personal data, and in need of no storage. Keys registered
    /// before carry the account id's 16 bytes; each key keeps the handle it was created with.
    fn handle(&self, user: UserId) -> Vec<u8> {
        let key = self
            .crypto
            .hmac_sha256(self.config.key().bytes(), HANDLE_LABEL);
        self.crypto
            .hmac_sha256(&key, user.as_uuid().as_bytes())
            .to_vec()
    }

    /// A new ceremony with a random 32-byte challenge.
    fn ceremony(&self, user: UserId, purpose: CeremonyPurpose, binding: Binding<'_>) -> Ceremony {
        let now = self.clock.now();
        Ceremony {
            user_id: user,
            purpose,
            binding: binding.bytes(),
            challenge: self.crypto.random().to_vec(),
            created_at: now,
            expires_at: now + CEREMONY,
        }
    }

    /// Verifies a registration response against its ceremony and builds the key to store.
    /// `InvalidCode` when it does not verify (the reason is logged). With `passkey`, user
    /// verification is required and a credential the browser reports as not discoverable
    /// (`credProps.rk` false) is refused: the options required a resident key, so a browser that
    /// does not report it made one or failed.
    fn attest(
        &self,
        keys: &Keys,
        user: &User,
        ceremony: &Ceremony,
        response: &Attestation,
        label: String,
        passkey: bool,
    ) -> AuthResult<Passkey> {
        if passkey && response.discoverable == Some(false) {
            tracing::warn!(user_id = %user.id, reason = "not-discoverable", "rsauth.mfa.webauthn.rejected");
            return Err(AuthError::InvalidCode);
        }
        let expected = Expectation::new(
            &ceremony.challenge,
            keys.config.rp_id(),
            keys.config.origins(),
            passkey || USER_VERIFICATION,
        );
        let credential = keys
            .verifier
            .register(&expected, response)
            .map_err(|reason| {
                tracing::warn!(user_id = %user.id, reason = %reason, "rsauth.mfa.webauthn.rejected");
                AuthError::InvalidCode
            })?;
        tracing::info!(
            user_id = %user.id,
            user_verified = credential.user_verified,
            "rsauth.mfa.webauthn.attested"
        );
        Ok(Passkey {
            id: PasskeyId::generate(),
            user_id: user.id,
            credential_id: credential.credential_id,
            public_key: credential.public_key,
            sign_count: credential.sign_count,
            transports: response.transports.clone(),
            aaguid: credential.aaguid,
            label,
            backup_eligible: credential.backup_eligible,
            backup_state: credential.backup_state,
            discoverable: response.discoverable,
            user_handle: self.handle(user.id),
            sign_in: passkey,
            created_at: self.clock.now(),
            last_used_at: None,
        })
    }
}

/// The rules the core keeps on a verified assertion of `key`: the user handle (when the
/// authenticator returned one; always for passkey sign-in, `sign_in`), the backup eligibility
/// (which never changes), and the signature counter (WebAuthn Level 3, section 7.2, step 21:
/// once the stored counter is nonzero, the new one must be higher, so a drop to 0 is refused
/// too, a sign of a cloned authenticator; a key that never counts stays at 0 and passes).
fn admits(key: &Passkey, assertion: &Assertion, verified: &Verified, sign_in: bool) -> bool {
    let handle_ok = match &assertion.user_handle {
        Some(handle) => same(handle, &key.user_handle),
        None => !sign_in,
    };
    if !handle_ok || verified.backup_eligible != key.backup_eligible {
        tracing::warn!(user_id = %key.user_id, passkey_id = %key.id, reason = "credential", "rsauth.mfa.webauthn.rejected");
        return false;
    }
    if key.sign_count > 0 && verified.sign_count <= key.sign_count {
        tracing::warn!(
            user_id = %key.user_id,
            passkey_id = %key.id,
            stored = key.sign_count,
            received = verified.sign_count,
            "rsauth.mfa.webauthn.counter"
        );
        return false;
    }
    true
}

fn timeout_ms() -> u32 {
    u32::try_from(CEREMONY.num_milliseconds()).unwrap_or(u32::MAX)
}

/// A key's label: trimmed, the default when empty or missing ("Passkey" for a sign-in
/// passkey), at most 64 characters without control characters (`Validation` on `label`).
fn label_text(label: Option<&str>, passkey: bool) -> AuthResult<String> {
    let text = label.map(str::trim).filter(|text| !text.is_empty());
    let default = if passkey {
        PASSKEY_LABEL
    } else {
        DEFAULT_LABEL
    };
    let label = Label::parse(text.unwrap_or(default), "label")?;
    Ok(label.as_str().to_owned())
}

fn full() -> AuthError {
    AuthError::validation(
        "credential",
        format!("An account can have at most {MAX_PASSKEYS} security keys."),
    )
}

/// The error of a refused [`Added`].
fn refusal(added: Added) -> AuthError {
    match added {
        Added::Full => full(),
        Added::Spent => AuthError::InvalidCode,
        // Taken, or enrolled meanwhile.
        _ => AuthError::FactorExists,
    }
}
