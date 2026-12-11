//! `MfaService`: two-factor authentication (ADR-008). Authenticator apps (TOTP, RFC 6238),
//! security keys and passkeys (WebAuthn, ADR-009, in `keys`), and single-use recovery codes as
//! a second step after a password or email sign-in, enrollment, step-up of a session, and the
//! changes of the factors themselves.
//!
//! Built by `AuthService::new` only while `AUTH_MFA` is on. While it is off, nothing in this
//! module runs: no route reaches it, its ports are never called, and sign-in answers as before.
//! Security keys add their own switch (`AUTH_MFA_WEBAUTHN`): while it is off, their ports are
//! never called either.

mod keys;
#[cfg(test)]
mod races;
#[cfg(test)]
mod tests;

use std::sync::Arc;

use chrono::{DateTime, TimeDelta, Utc};

use crate::config::{AuthConfig, MfaConfig, WebAuthnConfig};
use crate::entities::{
    Assertion, CeremonyPurpose, Factors, Lockout, MfaChallenge, MfaPurpose, Passkey, Principal,
    RECOVERY_CODES, Removal, Reservation, TotpFactor, User, display_recovery, read_recovery,
    recovery_code,
};
use crate::error::{AuthError, AuthResult};
use crate::ports::{
    Clock, MfaCrypto, MfaRepository, OpaqueRepository, PasskeyRepository, PasskeyVerifier, Ports,
    SessionRepository, TokenIssuer, UserRepository,
};
use crate::services::guard::{LoginGuard, Slot};
use crate::services::inputs::{MfaProof, MfaStep, MfaSummary, SignIn, SignedIn, TotpSetup};
use crate::services::sessions::SessionService;
use crate::services::shared::seconds_until;
use crate::services::stepup::StepUp;
use crate::totp;
use crate::values::{
    Assurance, AuthMethod, ClientInfo, FactorKind, Role, SessionId, TokenHash, UserId,
};

/// How long an unconfirmed authenticator secret stays usable.
const UNCONFIRMED: TimeDelta = TimeDelta::days(1);
/// Longest challenge token accepted from a client (issued tokens are 43 characters).
const MAX_TOKEN_CHARS: usize = 128;
/// The label the recovery code key is derived from (HMAC-SHA256 under `AUTH_MFA_KEY`).
const RECOVERY_LABEL: &[u8] = b"rsauth.mfa.recovery";

/// What started the ceremony a security key answers.
#[derive(Clone, Copy)]
pub(crate) enum Binding<'a> {
    /// A sign-in challenge (its token hash).
    Challenge(&'a TokenHash),
    /// The caller's session.
    Session(SessionId),
}

impl Binding<'_> {
    /// The bytes a ceremony stores for it.
    fn bytes(&self) -> Vec<u8> {
        match self {
            Self::Challenge(hash) => hash.as_bytes().to_vec(),
            Self::Session(session) => session.as_uuid().as_bytes().to_vec(),
        }
    }
}

/// What a code check accepts.
enum Expect<'a> {
    /// A current code of the confirmed authenticator, an unused recovery code, or an assertion
    /// of one of the account's security keys answering the ceremony of `purpose` this binding
    /// started.
    Any {
        purpose: CeremonyPurpose,
        binding: Binding<'a>,
    },
    /// A current code of this unconfirmed authenticator, which confirms it. With a challenge,
    /// the confirmation also consumes it, atomically.
    Enroll {
        factor: &'a TotpFactor,
        challenge: Option<&'a TokenHash>,
    },
}

/// A code check prepared before it counts against the lockout: everything that can fail for
/// reasons other than a wrong code (reading the authenticator, opening its secret, taking a
/// ceremony) is done.
pub(crate) enum Check<'a> {
    /// An authenticator code and the factor's opened secret; `previous` when the previous key
    /// opened it.
    Totp {
        factor: TotpFactor,
        secret: Vec<u8>,
        previous: bool,
        code: u32,
    },
    /// A recovery code, normalized.
    Recovery(String),
    /// An assertion of one of the account's keys, and the challenge of the ceremony it answers.
    Key {
        key: Box<Passkey>,
        challenge: Vec<u8>,
        assertion: &'a Assertion,
    },
    /// Nothing that can pass: a malformed code, an authenticator code without an
    /// authenticator, or an assertion of a credential the account does not hold.
    Nothing,
}

/// The ports and relying party of security keys, while they are on.
pub(crate) struct Keys {
    repo: Arc<dyn PasskeyRepository>,
    verifier: Arc<dyn PasskeyVerifier>,
    config: WebAuthnConfig,
}

pub struct MfaService {
    repo: Arc<dyn MfaRepository>,
    crypto: Arc<dyn MfaCrypto>,
    users: Arc<dyn UserRepository>,
    session_store: Arc<dyn SessionRepository>,
    tokens: Arc<dyn TokenIssuer>,
    clock: Arc<dyn Clock>,
    sessions: Arc<SessionService>,
    /// Failed code checks per client IP (shared limit with wrong passwords, own counts).
    guard: LoginGuard,
    step: StepUp,
    /// How recent the sign-in of a caller who starts enrollment must be.
    recent: TimeDelta,
    /// The failure window the second-step lockout counts in.
    window: TimeDelta,
    config: MfaConfig,
    /// Security keys, while `AUTH_MFA_WEBAUTHN` is on.
    keys: Option<Keys>,
    /// OPAQUE records, while password sign-in is enabled: a password challenge is checked
    /// against the account's record (a password changed since then voids it).
    records: Option<Arc<dyn OpaqueRepository>>,
    /// Whether passkey sign-in is enabled (`passkey` in `AUTH_METHODS`, ADR-015): only then are
    /// keys registered as sign-in passkeys.
    passkey: bool,
}

impl MfaService {
    /// Needs [`Ports::mfa`] and [`Ports::mfa_crypto`], and while security keys are on
    /// [`Ports::passkeys`] and [`Ports::webauthn`].
    pub(crate) fn new(
        ports: &Ports,
        config: &AuthConfig,
        settings: &MfaConfig,
        sessions: Arc<SessionService>,
    ) -> AuthResult<Self> {
        let (Some(repo), Some(crypto)) = (ports.mfa.clone(), ports.mfa_crypto.clone()) else {
            return Err(AuthError::internal(
                "rsauth.mfa.ports-missing",
                "two-factor authentication needs Ports::mfa and Ports::mfa_crypto",
            ));
        };
        let keys = match settings.webauthn() {
            None => None,
            Some(webauthn) => {
                let (Some(repo), Some(verifier)) = (ports.passkeys.clone(), ports.webauthn.clone())
                else {
                    return Err(AuthError::internal(
                        "rsauth.mfa.ports-missing",
                        "security keys need Ports::passkeys and Ports::webauthn",
                    ));
                };
                Some(Keys {
                    repo,
                    verifier,
                    config: webauthn.clone(),
                })
            }
        };
        Ok(Self {
            repo,
            crypto,
            users: ports.users.clone(),
            session_store: ports.sessions.clone(),
            tokens: ports.tokens.clone(),
            clock: ports.clock.clone(),
            sessions,
            guard: LoginGuard::new(ports.users.clone(), ports.clock.clone(), config),
            step: StepUp::new(ports, config),
            recent: config.recent_sign_in(),
            window: config.failure_window(),
            config: settings.clone(),
            keys,
            records: config
                .enabled(AuthMethod::Password)
                .then(|| ports.opaque_records.clone())
                .flatten(),
            passkey: config.passkey().is_some(),
        })
    }

    /// The settings: issuer, required roles, lifetimes, and limits.
    pub fn config(&self) -> &MfaConfig {
        &self.config
    }

    /// The account's two-factor state, for account screens (`GET /auth/me`). `method` is how the
    /// caller signed in ([`Principal::method`]): `required` is `false` for a method two-factor
    /// authentication does not cover (Microsoft, OpenID Connect), since the policy does not
    /// apply to that sign-in.
    pub async fn summary(&self, user: &User, method: AuthMethod) -> AuthResult<MfaSummary> {
        let factors = self.repo.factors(user.id).await?;
        Ok(MfaSummary {
            factors: self.kinds(&factors),
            recovery_codes: if factors.any() {
                factors.recovery_codes
            } else {
                0
            },
            required: self.config.covers(method) && self.config.requires(user.role),
        })
    }

    /// The second step a correct first factor of `user` with `method` needs: `None` when it
    /// needs none (MFA does not cover the method, or the account has no factor and its role
    /// does not require one). Otherwise a challenge when `issue` is set, else `MfaRequired` or
    /// `MfaEnrollmentRequired` for the calls that predate the second step.
    pub(crate) async fn screen(
        &self,
        user: &User,
        method: AuthMethod,
        issue: bool,
    ) -> AuthResult<Option<SignIn>> {
        if !self.config.covers(method) {
            return Ok(None);
        }
        let factors = self.repo.factors(user.id).await?;
        let (purpose, kinds) = if factors.any() {
            (MfaPurpose::Verify, self.kinds(&factors))
        } else if self.config.requires(user.role) {
            (MfaPurpose::Enroll, Vec::new())
        } else {
            return Ok(None);
        };
        if !issue {
            return Err(match purpose {
                MfaPurpose::Verify => AuthError::MfaRequired,
                MfaPurpose::Enroll => AuthError::MfaEnrollmentRequired,
            });
        }
        let now = self.clock.now();
        let (token, token_hash) = self.tokens.issue();
        let challenge = MfaChallenge {
            token_hash,
            user_id: user.id,
            purpose,
            method,
            created_at: now,
            expires_at: now + self.config.challenge_ttl(),
        };
        self.repo.issue(&challenge).await?;
        tracing::info!(
            user_id = %user.id,
            purpose = %purpose,
            method = %method,
            "rsauth.mfa.challenge-issued"
        );
        let step = MfaStep {
            challenge: token,
            factors: kinds,
            expires_at: challenge.expires_at,
        };
        Ok(Some(match purpose {
            MfaPurpose::Verify => SignIn::MfaRequired(step),
            MfaPurpose::Enroll => SignIn::EnrollmentRequired(step),
        }))
    }

    /// Finishes a sign-in that needs a second step: `proof` is a current authenticator code, an
    /// unused recovery code, or an assertion of a security key answering the ceremony
    /// [`MfaService::sign_in_options`] started for this challenge. The challenge is consumed and the answer is an `aal2` session with
    /// the first method and the factor (`{password, totp}`, for example). An unknown, expired,
    /// or spent challenge and a wrong or replayed code are `InvalidCode` and count against the
    /// client's IP; wrong codes also count toward the account's second-step lockout
    /// (`MfaLocked`). A disabled account fails with `Forbidden`, and a password challenge whose
    /// password changed after it was issued with `InvalidCode`; both are checked before the
    /// code, again after it, and once more after the session is stored, which withdraws it
    /// (see [`MfaService::establish`]).
    pub async fn verify<'a>(
        &self,
        challenge: &str,
        proof: impl Into<MfaProof<'a>>,
        client: &ClientInfo,
    ) -> AuthResult<SignedIn> {
        let slot = self.guard.admit(client)?;
        let Some((hash, challenge)) = self.open(challenge, MfaPurpose::Verify).await? else {
            return Err(reject(slot, client));
        };
        self.vet(&challenge).await?;
        let expect = Expect::Any {
            purpose: CeremonyPurpose::Verify,
            binding: Binding::Challenge(&hash),
        };
        let kind = self
            .prove(challenge.user_id, proof.into(), expect, slot, client)
            .await?;
        let user = self.settle(&hash, &challenge).await?;
        let methods = vec![challenge.method, kind.method()];
        let signed = self.establish(user, &challenge, methods, client).await?;
        tracing::info!(
            user_id = %signed.user.id,
            factor = %kind,
            ip = ?client.ip(),
            "rsauth.mfa.verified"
        );
        Ok(signed)
    }

    /// Starts the enrollment an enrollment challenge allows: stores a new unconfirmed secret
    /// (replacing an earlier one) and returns it. `InvalidCode` for an unknown, expired, or
    /// spent challenge (counted against the client's IP).
    pub async fn enroll(&self, challenge: &str, client: &ClientInfo) -> AuthResult<TotpSetup> {
        let slot = self.guard.admit(client)?;
        let Some((_, challenge)) = self.open(challenge, MfaPurpose::Enroll).await? else {
            return Err(reject(slot, client));
        };
        drop(slot);
        let user = self
            .users
            .get(challenge.user_id)
            .await?
            .ok_or(AuthError::InvalidCode)?;
        self.create(&user).await
    }

    /// Finishes an enrollment challenge with a current code of the secret [`MfaService::enroll`]
    /// returned: the authenticator becomes a factor, every session of the account is revoked,
    /// and the answer is an `aal2` session. Errors as for [`MfaService::verify`].
    ///
    /// The sign-in checks (a disabled account, a password changed since the challenge) run
    /// before the code, and the confirmation consumes the challenge in the same atomic step, so
    /// a challenge that is spent, expired, or revoked (a password change revokes it) never
    /// confirms a factor. They run again after the code and once more after the session is
    /// stored, so a change that lands meanwhile leaves no session.
    pub async fn finish(
        &self,
        challenge: &str,
        code: &str,
        client: &ClientInfo,
    ) -> AuthResult<SignedIn> {
        let slot = self.guard.admit(client)?;
        let Some((hash, challenge)) = self.open(challenge, MfaPurpose::Enroll).await? else {
            return Err(reject(slot, client));
        };
        let pending = self.pending(challenge.user_id).await?;
        let Some(pending) = pending else {
            return Err(reject(slot, client));
        };
        self.vet(&challenge).await?;
        let expect = Expect::Enroll {
            factor: &pending,
            challenge: Some(&hash),
        };
        self.prove(
            challenge.user_id,
            MfaProof::Code(code),
            expect,
            slot,
            client,
        )
        .await?;
        // A change that landed during the check still keeps the session from being issued.
        let user = self.vet(&challenge).await?;
        let revoked = self.revoke(user.id, None).await?;
        tracing::info!(user_id = %user.id, revoked, "rsauth.mfa.enrolled");
        let methods = vec![challenge.method, AuthMethod::Totp];
        self.establish(user, &challenge, methods, client).await
    }

    /// Runs the second factor on the caller's session and raises it to `aal2`, so sensitive
    /// operations pass for `AUTH_RECENT_SIGNIN_MINUTES`. `proof` is a code as for
    /// [`MfaService::verify`], or an assertion answering [`MfaService::step_up_options`].
    /// `Forbidden` for a caller without a session or of a method MFA does not cover;
    /// `NotFound` (`Authenticator`) without a primary factor.
    pub async fn step_up<'a>(
        &self,
        principal: &Principal,
        proof: impl Into<MfaProof<'a>>,
        client: &ClientInfo,
    ) -> AuthResult<()> {
        let session = self.own(principal)?;
        self.require_factor(principal.user_id).await?;
        let slot = self.guard.admit(client)?;
        let kind = self
            .prove(
                principal.user_id,
                proof.into(),
                Self::fresh(session),
                slot,
                client,
            )
            .await?;
        let now = self.clock.now();
        if !self
            .repo
            .step_up(principal.user_id, session, kind.method(), now)
            .await?
        {
            return Err(AuthError::Unauthorized);
        }
        tracing::info!(user_id = %principal.user_id, factor = %kind, "rsauth.mfa.stepped-up");
        Ok(())
    }

    /// Starts enrolling an authenticator for the caller: stores a new unconfirmed secret
    /// (replacing an earlier one) and returns it for the app. Needs a session of a covered
    /// method (`Forbidden`), and a step-up (`StepUpRequired`) while the account has a security
    /// key, otherwise a sign-in within `AUTH_RECENT_SIGNIN_MINUTES` (`ReauthRequired`);
    /// `AccountPending` for a pending account; `FactorExists` while an authenticator is
    /// confirmed.
    pub async fn begin(&self, principal: &Principal) -> AuthResult<TotpSetup> {
        self.own(principal)?;
        let user = self.admit(principal).await?;
        self.create(&user).await
    }

    /// Confirms the caller's unconfirmed authenticator with a current code: it becomes a factor,
    /// the caller's other sessions are revoked, and the current one becomes `aal2`.
    /// `NotFound` (`Authenticator`) without an unconfirmed one (or after a day);
    /// `FactorExists` when one is confirmed already; `InvalidCode` and `MfaLocked` as for
    /// [`MfaService::verify`].
    pub async fn confirm(
        &self,
        principal: &Principal,
        code: &str,
        client: &ClientInfo,
    ) -> AuthResult<()> {
        let session = self.own(principal)?;
        let Some(pending) = self.pending(principal.user_id).await? else {
            return Err(AuthError::not_found("Authenticator"));
        };
        let slot = self.guard.admit(client)?;
        let expect = Expect::Enroll {
            factor: &pending,
            challenge: None,
        };
        self.prove(
            principal.user_id,
            MfaProof::Code(code),
            expect,
            slot,
            client,
        )
        .await?;
        let revoked = self.revoke(principal.user_id, Some(session)).await?;
        let now = self.clock.now();
        self.repo
            .step_up(principal.user_id, session, AuthMethod::Totp, now)
            .await?;
        tracing::info!(user_id = %principal.user_id, revoked, "rsauth.mfa.enrolled");
        Ok(())
    }

    /// Removes the caller's authenticator (and the recovery codes, when no security key
    /// remains), and revokes the caller's other sessions and open challenges. Needs a step-up
    /// (`StepUpRequired`) and a fresh `proof` (a current authenticator code, a recovery code, or
    /// a security key's assertion answering [`MfaService::step_up_options`]). `LastFactor` while
    /// the caller's role requires MFA and no usable security key remains (stored keys count only
    /// while `AUTH_MFA_WEBAUTHN` is on).
    pub async fn remove<'a>(
        &self,
        principal: &Principal,
        proof: impl Into<MfaProof<'a>>,
        client: &ClientInfo,
    ) -> AuthResult<()> {
        let (user, session) = self.change(principal).await?;
        let factors = self.repo.factors(user.id).await?;
        if !factors.totp {
            return Err(AuthError::not_found("Authenticator"));
        }
        let keep = self.config.requires(user.role);
        let keys = self.keys.is_some();
        if keep && factors.usable(keys) <= 1 {
            return Err(AuthError::LastFactor);
        }
        let slot = self.guard.admit(client)?;
        self.prove(user.id, proof.into(), Self::fresh(session), slot, client)
            .await?;
        match self.repo.remove(user.id, keep, keys).await? {
            Removal::Removed => {}
            Removal::Last => return Err(AuthError::LastFactor),
            _ => return Err(AuthError::not_found("Authenticator")),
        }
        let revoked = self.revoke(user.id, Some(session)).await?;
        tracing::info!(user_id = %user.id, factor = %FactorKind::Totp, revoked, "rsauth.mfa.removed");
        Ok(())
    }

    /// Generates new recovery codes for the caller, replacing every earlier one, and returns
    /// them grouped for display (`ABCDE-FGHJK`), shown once. Needs a step-up and a fresh
    /// `proof`, as [`MfaService::remove`].
    pub async fn generate<'a>(
        &self,
        principal: &Principal,
        proof: impl Into<MfaProof<'a>>,
        client: &ClientInfo,
    ) -> AuthResult<Vec<String>> {
        let (user, session) = self.change(principal).await?;
        let slot = self.guard.admit(client)?;
        self.prove(user.id, proof.into(), Self::fresh(session), slot, client)
            .await?;
        let codes: Vec<String> = (0..RECOVERY_CODES)
            .map(|_| recovery_code(&self.crypto.random()))
            .collect();
        let key = self.recovery_key(self.config.key().bytes());
        let hashes: Vec<TokenHash> = codes
            .iter()
            .map(|code| TokenHash::new(self.crypto.hmac_sha256(&key, code.as_bytes())))
            .collect();
        if !self
            .repo
            .replace_codes(user.id, &hashes, self.clock.now())
            .await?
        {
            return Err(AuthError::not_found("Authenticator"));
        }
        tracing::info!(user_id = %user.id, "rsauth.mfa.recovery-generated");
        Ok(codes.iter().map(|code| display_recovery(code)).collect())
    }

    /// Deletes the caller's recovery codes. Needs a step-up and a fresh `proof`, as
    /// [`MfaService::remove`].
    pub async fn clear<'a>(
        &self,
        principal: &Principal,
        proof: impl Into<MfaProof<'a>>,
        client: &ClientInfo,
    ) -> AuthResult<()> {
        let (user, session) = self.change(principal).await?;
        let slot = self.guard.admit(client)?;
        self.prove(user.id, proof.into(), Self::fresh(session), slot, client)
            .await?;
        let deleted = self.repo.delete_codes(user.id).await?;
        tracing::info!(user_id = %user.id, deleted, "rsauth.mfa.recovery-cleared");
        Ok(())
    }

    /// Clears another account's second factors, for deployments without self-serve recovery
    /// (`AUTH_MFA_ADMIN_RESET`, ADR-015): its authenticator, security keys and sign-in
    /// passkeys, recovery codes, open challenges and ceremonies, and second-step failures, in
    /// one transaction, then revokes every session of the account. Returns how many
    /// authenticators and keys were deleted. Logged as `rsauth.mfa.admin-reset` with both
    /// accounts, never with a secret. The account's vault slots stay (ADR-012).
    ///
    /// Needs an administrator (`Forbidden`, `AccountPending`) with a step-up, as every
    /// administrator write (`StepUpRequired`); `Forbidden` while `AUTH_MFA_ADMIN_RESET` is off
    /// and for the administrator's own account, which changes its factors itself; `NotFound`
    /// (`User`) for an unknown account.
    pub async fn reset(&self, actor: &Principal, id: UserId) -> AuthResult<u64> {
        if actor.pending {
            return Err(AuthError::AccountPending);
        }
        actor.require(Role::Administrator)?;
        if !self.config.admin_reset() {
            return Err(AuthError::forbidden(
                "Administrators cannot reset two-factor authentication on this server.",
            ));
        }
        if actor.user_id == id {
            return Err(AuthError::forbidden(
                "Change your own second factors in your account settings.",
            ));
        }
        self.step.check(actor).await?;
        let user = self
            .users
            .get(id)
            .await?
            .ok_or(AuthError::not_found("User"))?;
        let removed = self.repo.reset(user.id).await?;
        let revoked = match self.session_store.delete_all(user.id, None).await {
            Ok(revoked) => revoked,
            Err(error) => {
                // The factors are gone but sessions remain: the caller must see the failure.
                tracing::error!(
                    actor_id = %actor.user_id,
                    user_id = %user.id,
                    removed,
                    error = %error,
                    "rsauth.mfa.admin-reset.revoke-failed"
                );
                return Err(error);
            }
        };
        tracing::warn!(
            actor_id = %actor.user_id,
            user_id = %user.id,
            removed,
            revoked,
            "rsauth.mfa.admin-reset"
        );
        Ok(removed)
    }

    /// Deletes expired challenges, unconfirmed authenticators older than a day, and failure
    /// records that never locked and no longer count; returns how many rows.
    pub async fn purge(&self) -> AuthResult<u64> {
        let now = self.clock.now();
        self.repo
            .purge(now, now - UNCONFIRMED.max(self.window))
            .await
    }

    /// The session of a caller who may change their factors: a session of a covered method
    /// (`Forbidden` otherwise).
    fn own(&self, principal: &Principal) -> AuthResult<SessionId> {
        match principal.session_id {
            Some(session) if self.config.covers(principal.method) => Ok(session),
            _ => Err(AuthError::forbidden(
                "Two-factor authentication needs a password or email sign-in.",
            )),
        }
    }

    /// The checks every change of a confirmed factor shares: a session of a covered method, a
    /// primary factor, and a step-up. Returns the account and the session.
    async fn change(&self, principal: &Principal) -> AuthResult<(User, SessionId)> {
        let session = self.own(principal)?;
        self.step.check(principal).await?;
        self.require_factor(principal.user_id).await?;
        let user = self
            .users
            .get(principal.user_id)
            .await?
            .ok_or(AuthError::Unauthorized)?;
        Ok((user, session))
    }

    /// The check before a new factor (an authenticator or a security key) of a signed-in
    /// caller: `AccountPending` for a pending account; while the account has a primary factor a
    /// step-up (`StepUpRequired`), otherwise a sign-in within `AUTH_RECENT_SIGNIN_MINUTES`
    /// (`ReauthRequired`), so an older session someone took over cannot enroll its own factor.
    /// Returns the account.
    async fn admit(&self, principal: &Principal) -> AuthResult<User> {
        if principal.pending {
            return Err(AuthError::AccountPending);
        }
        if self.repo.factors(principal.user_id).await?.any() {
            self.step.check(principal).await?;
        } else if !principal.signed_in_within(self.recent, self.clock.now()) {
            tracing::info!(user_id = %principal.user_id, "rsauth.mfa.reauth-required");
            return Err(AuthError::ReauthRequired);
        }
        self.users
            .get(principal.user_id)
            .await?
            .ok_or(AuthError::Unauthorized)
    }

    /// What a fresh second factor of the caller accepts: a code, or a key answering the
    /// session's step-up ceremony.
    fn fresh(session: SessionId) -> Expect<'static> {
        Expect::Any {
            purpose: CeremonyPurpose::StepUp,
            binding: Binding::Session(session),
        }
    }

    /// Revokes the account's sessions (but `keep`) and its open challenges and ceremonies, after
    /// a factor was enrolled or removed; returns how many sessions.
    async fn revoke(&self, user: UserId, keep: Option<SessionId>) -> AuthResult<u64> {
        let revoked = self.session_store.delete_all(user, keep).await?;
        let challenges = self.repo.revoke_challenges(user).await?;
        if challenges > 0 {
            tracing::info!(user_id = %user, revoked = challenges, "rsauth.mfa.challenges-revoked");
        }
        Ok(revoked)
    }

    /// The kinds a client can use: security keys only while they are on (an account whose keys
    /// remain after they were turned off still needs its second step, and finishes it with an
    /// authenticator or a recovery code when it has one; otherwise it waits until keys are back).
    fn kinds(&self, factors: &Factors) -> Vec<FactorKind> {
        factors
            .kinds()
            .into_iter()
            .filter(|kind| *kind != FactorKind::WebAuthn || self.keys.is_some())
            .collect()
    }

    /// `NotFound` (`Authenticator`) unless the account has a primary factor.
    async fn require_factor(&self, user: UserId) -> AuthResult<()> {
        if self.repo.factors(user).await?.any() {
            Ok(())
        } else {
            Err(AuthError::not_found("Authenticator"))
        }
    }

    /// Stores a new unconfirmed secret for `user` and returns it for the app.
    async fn create(&self, user: &User) -> AuthResult<TotpSetup> {
        let random = self.crypto.random();
        let secret = &random[..totp::SECRET_BYTES];
        let sealed = self
            .crypto
            .seal(self.config.key().bytes(), secret, &aad(user.id));
        let factor = TotpFactor {
            user_id: user.id,
            secret: sealed,
            last_step: 0,
            created_at: self.clock.now(),
            confirmed_at: None,
        };
        if !self.repo.begin(&factor).await? {
            return Err(AuthError::FactorExists);
        }
        let encoded = totp::base32(secret);
        let uri = totp::uri(self.config.issuer(), user.username.as_str(), &encoded);
        Ok(TotpSetup {
            secret: encoded,
            uri,
        })
    }

    /// The account's unconfirmed authenticator while it is usable. `FactorExists` when the
    /// authenticator is confirmed already.
    async fn pending(&self, user: UserId) -> AuthResult<Option<TotpFactor>> {
        match self.repo.totp(user).await? {
            Some(factor) if factor.confirmed_at.is_some() => Err(AuthError::FactorExists),
            Some(factor) if self.clock.now() < factor.created_at + UNCONFIRMED => Ok(Some(factor)),
            _ => Ok(None),
        }
    }

    /// The open challenge of `purpose` with this token, and its hash.
    async fn open(
        &self,
        token: &str,
        purpose: MfaPurpose,
    ) -> AuthResult<Option<(TokenHash, MfaChallenge)>> {
        if token.is_empty() || token.len() > MAX_TOKEN_CHARS {
            return Ok(None);
        }
        let hash = self.tokens.hash(token);
        let challenge = self
            .repo
            .challenge(&hash, self.clock.now())
            .await?
            .filter(|challenge| challenge.purpose == purpose);
        Ok(challenge.map(|challenge| (hash, challenge)))
    }

    /// Issues the `aal2` session of a finished second step, then checks the sign-in again
    /// ([`MfaService::vet`]) now that the session is stored. A password change or reset, or a
    /// disabled account, that landed after the earlier check revoked the account's sessions
    /// before this one existed: the session is withdrawn and the step fails as the check does.
    /// A change that lands later revokes the session itself, so no second step finished under
    /// a replaced password keeps a session.
    async fn establish(
        &self,
        user: User,
        challenge: &MfaChallenge,
        methods: Vec<AuthMethod>,
        client: &ClientInfo,
    ) -> AuthResult<SignedIn> {
        let signed = self
            .sessions
            .establish(user, methods, Assurance::Aal2, client)
            .await?;
        if let Err(error) = self.vet(challenge).await {
            self.sessions.withdraw(&signed).await?;
            tracing::info!(
                user_id = %signed.user.id,
                session_id = %signed.session.id,
                "rsauth.mfa.session-withdrawn"
            );
            return Err(error);
        }
        Ok(signed)
    }

    /// After a correct second factor: consumes the challenge (`InvalidCode` when another request
    /// did first), then checks the account again ([`MfaService::vet`]).
    async fn settle(&self, hash: &TokenHash, challenge: &MfaChallenge) -> AuthResult<User> {
        if !self.repo.consume(hash, self.clock.now()).await? {
            return Err(AuthError::InvalidCode);
        }
        self.vet(challenge).await
    }

    /// The account of a challenge, while its sign-in still stands: `Forbidden` for a disabled
    /// account, `InvalidCode` for a deleted one or a password changed since the challenge.
    async fn vet(&self, challenge: &MfaChallenge) -> AuthResult<User> {
        let user = self
            .users
            .get(challenge.user_id)
            .await?
            .ok_or(AuthError::InvalidCode)?;
        if user.is_disabled() {
            return Err(AuthError::forbidden("This account is disabled."));
        }
        if challenge.method == AuthMethod::Password {
            // The account's OPAQUE record (ADR-011): its change time tells whether the password
            // changed since the challenge.
            let changed_at = match &self.records {
                Some(records) => records
                    .find(&user.username)
                    .await?
                    .and_then(|(found, record)| (found.id == user.id).then_some(record))
                    .flatten()
                    .map(|record| record.changed_at),
                None => None,
            };
            let changed = changed_at.is_none_or(|at| at > challenge.created_at);
            if changed {
                tracing::info!(user_id = %user.id, "rsauth.login.superseded");
                return Err(AuthError::InvalidCode);
            }
        }
        Ok(user)
    }

    /// Checks a code under the account's second-step lockout: prepares the check (an
    /// unreadable secret fails here, without counting), reserves it, runs it, and clears the
    /// failures on success or settles the failure (locking at the limit, longer after each
    /// consecutive lock). A failure also keeps the client's slot.
    async fn prove(
        &self,
        user: UserId,
        proof: MfaProof<'_>,
        expect: Expect<'_>,
        slot: Slot<'_>,
        client: &ClientInfo,
    ) -> AuthResult<FactorKind> {
        let Some(check) = self.prepare(user, proof, &expect).await? else {
            // No open ceremony: like an unknown challenge, counted against the client only.
            return Err(reject(slot, client));
        };
        let confirming = match expect {
            Expect::Enroll { challenge, .. } => Some(challenge),
            Expect::Any { .. } => None,
        };
        self.guarded(user, check, confirming, slot, client).await
    }

    /// Runs a prepared check under the account's second-step lockout: reserves it, runs it, and
    /// clears the failures on success or settles the failure. `confirming` as for
    /// [`MfaService::totp`].
    async fn guarded(
        &self,
        user: UserId,
        check: Check<'_>,
        confirming: Option<Option<&TokenHash>>,
        slot: Slot<'_>,
        client: &ClientInfo,
    ) -> AuthResult<FactorKind> {
        let now = self.clock.now();
        let threshold = self.config.max_failures();
        let seen = match self
            .repo
            .reserve(user, now, now - self.window, threshold)
            .await?
        {
            Reservation::Granted(lockout) => lockout,
            Reservation::Refused(lockout) => {
                let until = lockout
                    .locked(now)
                    .unwrap_or_else(|| now + self.config.lock_length(lockout.lockouts));
                return Err(AuthError::MfaLocked {
                    retry_after_secs: seconds_until(now, until),
                });
            }
        };
        if let Some(kind) = self.attempt(user, check, confirming).await? {
            drop(slot);
            let now = self.clock.now();
            return match self.repo.clear(user, now).await? {
                None => Ok(kind),
                Some(lockout) => Err(AuthError::MfaLocked {
                    retry_after_secs: seconds_until(now, lockout.locked(now).unwrap_or(now)),
                }),
            };
        }
        slot.keep();
        tracing::warn!(
            user_id = %user,
            ip = ?client.ip(),
            count = seen.failed_count,
            "rsauth.mfa.code-rejected"
        );
        match self.tally(user, seen).await? {
            None => Err(AuthError::InvalidCode),
            Some(until) => Err(AuthError::MfaLocked {
                retry_after_secs: seconds_until(self.clock.now(), until),
            }),
        }
    }

    /// Counts one failure toward the account's second-step lockout without a check: a sign-in
    /// passkey whose signature verified but a rule refused (ADR-015). Locks at the limit, and
    /// does nothing while the account is already locked or its window is full.
    pub(crate) async fn count(&self, user: UserId) -> AuthResult<()> {
        let now = self.clock.now();
        let threshold = self.config.max_failures();
        if let Reservation::Granted(seen) = self
            .repo
            .reserve(user, now, now - self.window, threshold)
            .await?
        {
            self.tally(user, seen).await?;
        }
        Ok(())
    }

    /// Locks the second step once a reserved failure `seen` reaches the limit (longer after each
    /// consecutive lock); the end of the lock, or `None` below the limit.
    async fn tally(&self, user: UserId, seen: Lockout) -> AuthResult<Option<DateTime<Utc>>> {
        if seen.failed_count < self.config.max_failures() {
            return Ok(None);
        }
        let until = self.clock.now() + self.config.lock_length(seen.lockouts);
        if self.repo.lock(user, seen, until).await? {
            tracing::info!(user_id = %user, until = %until, "rsauth.mfa.locked");
        }
        Ok(Some(until))
    }

    /// Reads what a check needs; `None` when a key's ceremony is not open (spent, expired, or
    /// never started). An authenticator secret that opens with no configured key is an
    /// `Internal` error (`rsauth.mfa.secret-unreadable`), not a wrong code: the person typed
    /// nothing wrong, so it must not count toward their lockout.
    async fn prepare<'a>(
        &self,
        user: UserId,
        proof: MfaProof<'a>,
        expect: &Expect<'_>,
    ) -> AuthResult<Option<Check<'a>>> {
        let code = match proof {
            MfaProof::Code(code) => code,
            MfaProof::Key(assertion) => {
                let Expect::Any { purpose, binding } = expect else {
                    return Ok(Some(Check::Nothing));
                };
                return self.prepare_key(user, assertion, *purpose, *binding).await;
            }
        };
        let Some(digits) = totp::read(code) else {
            return Ok(Some(match expect {
                Expect::Any { .. } => read_recovery(code).map_or(Check::Nothing, Check::Recovery),
                Expect::Enroll { .. } => Check::Nothing,
            }));
        };
        let factor = match expect {
            Expect::Enroll { factor, .. } => (*factor).clone(),
            Expect::Any { .. } => {
                let confirmed = self
                    .repo
                    .totp(user)
                    .await?
                    .filter(|factor| factor.confirmed_at.is_some());
                let Some(factor) = confirmed else {
                    return Ok(Some(Check::Nothing));
                };
                factor
            }
        };
        let (secret, previous) = self.unseal(&factor)?;
        Ok(Some(Check::Totp {
            factor,
            secret,
            previous,
            code: digits,
        }))
    }

    /// Opens an authenticator secret with the current key, or else the previous one (then
    /// `true`).
    fn unseal(&self, factor: &TotpFactor) -> AuthResult<(Vec<u8>, bool)> {
        let aad = aad(factor.user_id);
        for (index, key) in self.config.keys().enumerate() {
            if let Some(secret) = self.crypto.open(key.bytes(), &factor.secret, &aad) {
                return Ok((secret, index > 0));
            }
        }
        tracing::error!(user_id = %factor.user_id, "rsauth.mfa.secret-unreadable");
        Err(AuthError::internal(
            "rsauth.mfa.secret-unreadable",
            "an authenticator secret opens with neither AUTH_MFA_KEY nor AUTH_MFA_KEY_PREVIOUS",
        ))
    }

    /// Runs one prepared code check; the kind of factor that passed, or `None`.
    async fn attempt(
        &self,
        user: UserId,
        check: Check<'_>,
        confirming: Option<Option<&TokenHash>>,
    ) -> AuthResult<Option<FactorKind>> {
        match check {
            Check::Nothing => Ok(None),
            Check::Key {
                key,
                challenge,
                assertion,
            } => Ok(self
                .assert_key(&key, &challenge, assertion)
                .await?
                .then_some(FactorKind::WebAuthn)),
            Check::Totp {
                factor,
                secret,
                previous,
                code,
            } => Ok(self
                .totp(&factor, &secret, previous, code, confirming)
                .await?
                .then_some(FactorKind::Totp)),
            Check::Recovery(code) => {
                let hashes: Vec<TokenHash> = self
                    .config
                    .keys()
                    .map(|key| {
                        let key = self.recovery_key(key.bytes());
                        TokenHash::new(self.crypto.hmac_sha256(&key, code.as_bytes()))
                    })
                    .collect();
                let redeemed = self
                    .repo
                    .redeem_code(user, &hashes, self.clock.now())
                    .await?;
                if redeemed {
                    tracing::info!(user_id = %user, "rsauth.mfa.recovery-used");
                }
                Ok(redeemed.then_some(FactorKind::RecoveryCode))
            }
        }
    }

    /// Checks an authenticator code against the time steps within the skew that are above the
    /// factor's last step, and stores the matching step atomically. `confirming` is `Some` for
    /// an unconfirmed factor, which this confirms (consuming the challenge it holds, if any). A
    /// secret opened with the previous key is stored again under the current one.
    async fn totp(
        &self,
        factor: &TotpFactor,
        secret: &[u8],
        previous: bool,
        code: u32,
        confirming: Option<Option<&TokenHash>>,
    ) -> AuthResult<bool> {
        let now = totp::step(self.clock.now());
        let skew = i64::from(self.config.skew());
        let matched = (now - skew..=now + skew)
            .filter(|step| *step > factor.last_step)
            .find(|step| totp::code(self.crypto.as_ref(), secret, *step) == code);
        let Some(step) = matched else {
            return Ok(false);
        };
        let resealed = previous.then(|| {
            self.crypto
                .seal(self.config.key().bytes(), secret, &aad(factor.user_id))
        });
        match confirming {
            Some(challenge) => {
                self.repo
                    .confirm(
                        factor,
                        step,
                        resealed.as_deref(),
                        self.clock.now(),
                        challenge,
                    )
                    .await
            }
            None => self.repo.advance(factor, step, resealed.as_deref()).await,
        }
    }

    /// The key recovery codes are hashed under, derived from a server key.
    fn recovery_key(&self, key: &[u8; 32]) -> [u8; 32] {
        self.crypto.hmac_sha256(key, RECOVERY_LABEL)
    }
}

/// Fails a request whose challenge (or pending authenticator) is unknown: counted against the
/// client's IP, answered `InvalidCode`.
fn reject(slot: Slot<'_>, client: &ClientInfo) -> AuthError {
    slot.keep();
    tracing::warn!(ip = ?client.ip(), "rsauth.mfa.code-rejected");
    AuthError::InvalidCode
}

/// The associated data of an account's authenticator secret: a version label and the account
/// id, so a secret moved to another account fails to open.
fn aad(user: UserId) -> Vec<u8> {
    format!("rsauth/mfa/totp/v1:{user}").into_bytes()
}
