//! `MfaService`: two-factor authentication (ADR-008). Authenticator apps (TOTP, RFC 6238) and
//! single-use recovery codes as a second step after a password or email sign-in, enrollment,
//! step-up of a session, and the changes of the factors themselves.
//!
//! Built by `AuthService::new` only while `AUTH_MFA` is on. While it is off, nothing in this
//! module runs: no route reaches it, its ports are never called, and sign-in answers as before.

#[cfg(test)]
mod tests;

use std::sync::Arc;

use chrono::TimeDelta;

use crate::config::{AuthConfig, MfaConfig};
use crate::entities::{
    MfaChallenge, MfaPurpose, Principal, RECOVERY_CODES, Reservation, TotpFactor, User,
    display_recovery, read_recovery, recovery_code,
};
use crate::error::{AuthError, AuthResult};
use crate::ports::{
    Clock, MfaCrypto, MfaRepository, Ports, SessionRepository, TokenIssuer, UserRepository,
};
use crate::services::guard::{LoginGuard, Slot};
use crate::services::inputs::{MfaStep, MfaSummary, SignIn, SignedIn, TotpSetup};
use crate::services::sessions::SessionService;
use crate::services::shared::seconds_until;
use crate::services::stepup::StepUp;
use crate::totp;
use crate::values::{Assurance, AuthMethod, ClientInfo, FactorKind, SessionId, TokenHash, UserId};

/// How long an unconfirmed authenticator secret stays usable.
const UNCONFIRMED: TimeDelta = TimeDelta::days(1);
/// Longest challenge token accepted from a client (issued tokens are 43 characters).
const MAX_TOKEN_CHARS: usize = 128;
/// The label the recovery code key is derived from (HMAC-SHA256 under `AUTH_MFA_KEY`).
const RECOVERY_LABEL: &[u8] = b"rsauth.mfa.recovery";

/// What a code check accepts.
enum Expect<'a> {
    /// A current code of the confirmed authenticator, or an unused recovery code.
    Any,
    /// A current code of this unconfirmed authenticator, which confirms it.
    Enroll(&'a TotpFactor),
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
}

impl MfaService {
    /// Needs [`Ports::mfa`] and [`Ports::mfa_crypto`].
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
        })
    }

    /// The settings: issuer, required roles, lifetimes, and limits.
    pub fn config(&self) -> &MfaConfig {
        &self.config
    }

    /// The account's two-factor state, for account screens (`GET /auth/me`).
    pub async fn summary(&self, user: &User) -> AuthResult<MfaSummary> {
        let factors = self.repo.factors(user.id).await?;
        Ok(MfaSummary {
            factors: factors.kinds(),
            recovery_codes: if factors.totp {
                factors.recovery_codes
            } else {
                0
            },
            required: self.config.requires(user.role),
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
            (MfaPurpose::Verify, factors.kinds())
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

    /// Finishes a sign-in that needs a second step: `code` is a current authenticator code or an
    /// unused recovery code. The challenge is consumed and the answer is an `aal2` session with
    /// the first method and the factor (`{password, totp}`, for example). An unknown, expired,
    /// or spent challenge and a wrong or replayed code are `InvalidCode` and count against the
    /// client's IP; wrong codes also count toward the account's second-step lockout
    /// (`MfaLocked`). A disabled account fails with `Forbidden`, and a password challenge whose
    /// password changed after it was issued with `InvalidCode`.
    pub async fn verify(
        &self,
        challenge: &str,
        code: &str,
        client: &ClientInfo,
    ) -> AuthResult<SignedIn> {
        let slot = self.guard.admit(client)?;
        let Some((hash, challenge)) = self.open(challenge, MfaPurpose::Verify).await? else {
            return Err(reject(slot, client));
        };
        let kind = self
            .prove(challenge.user_id, code, Expect::Any, slot, client)
            .await?;
        let user = self.settle(&hash, &challenge).await?;
        let methods = vec![challenge.method, kind.method()];
        let signed = self
            .sessions
            .establish(user, methods, Assurance::Aal2, client)
            .await?;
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
        self.prove(
            challenge.user_id,
            code,
            Expect::Enroll(&pending),
            slot,
            client,
        )
        .await?;
        let user = self.settle(&hash, &challenge).await?;
        let revoked = self.session_store.delete_all(user.id, None).await?;
        tracing::info!(user_id = %user.id, revoked, "rsauth.mfa.enrolled");
        let methods = vec![challenge.method, AuthMethod::Totp];
        self.sessions
            .establish(user, methods, Assurance::Aal2, client)
            .await
    }

    /// Runs the second factor on the caller's session (`code` as for [`MfaService::verify`]) and
    /// raises it to `aal2`, so sensitive operations pass for `AUTH_RECENT_SIGNIN_MINUTES`.
    /// `Forbidden` for a caller without a session or of a method MFA does not cover;
    /// `NotFound` (`Authenticator`) without a confirmed authenticator.
    pub async fn step_up(
        &self,
        principal: &Principal,
        code: &str,
        client: &ClientInfo,
    ) -> AuthResult<()> {
        let session = self.own(principal)?;
        self.require_factor(principal.user_id).await?;
        let slot = self.guard.admit(client)?;
        let kind = self
            .prove(principal.user_id, code, Expect::Any, slot, client)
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
    /// method (`Forbidden`) that signed in within `AUTH_RECENT_SIGNIN_MINUTES`
    /// (`ReauthRequired`); `AccountPending` for a pending account; `FactorExists` while an
    /// authenticator is confirmed.
    pub async fn begin(&self, principal: &Principal) -> AuthResult<TotpSetup> {
        self.own(principal)?;
        if principal.pending {
            return Err(AuthError::AccountPending);
        }
        if !principal.signed_in_within(self.recent, self.clock.now()) {
            tracing::info!(user_id = %principal.user_id, "rsauth.mfa.reauth-required");
            return Err(AuthError::ReauthRequired);
        }
        let user = self
            .users
            .get(principal.user_id)
            .await?
            .ok_or(AuthError::Unauthorized)?;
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
        self.prove(
            principal.user_id,
            code,
            Expect::Enroll(&pending),
            slot,
            client,
        )
        .await?;
        let revoked = self
            .session_store
            .delete_all(principal.user_id, Some(session))
            .await?;
        let now = self.clock.now();
        self.repo
            .step_up(principal.user_id, session, AuthMethod::Totp, now)
            .await?;
        tracing::info!(user_id = %principal.user_id, revoked, "rsauth.mfa.enrolled");
        Ok(())
    }

    /// Removes the caller's authenticator and its recovery codes, and revokes the caller's other
    /// sessions. Needs a step-up (`StepUpRequired`) and a fresh `code` (a current authenticator
    /// code or a recovery code). `LastFactor` while the caller's role requires MFA.
    pub async fn remove(
        &self,
        principal: &Principal,
        code: &str,
        client: &ClientInfo,
    ) -> AuthResult<()> {
        let user = self.change(principal).await?;
        if self.config.requires(user.role) {
            return Err(AuthError::LastFactor);
        }
        let slot = self.guard.admit(client)?;
        self.prove(user.id, code, Expect::Any, slot, client).await?;
        if !self.repo.remove(user.id).await? {
            return Err(AuthError::not_found("Authenticator"));
        }
        let revoked = self
            .session_store
            .delete_all(user.id, principal.session_id)
            .await?;
        tracing::info!(user_id = %user.id, revoked, "rsauth.mfa.removed");
        Ok(())
    }

    /// Generates new recovery codes for the caller, replacing every earlier one, and returns
    /// them grouped for display (`ABCDE-FGHJK`), shown once. Needs a step-up and a fresh `code`,
    /// as [`MfaService::remove`].
    pub async fn generate(
        &self,
        principal: &Principal,
        code: &str,
        client: &ClientInfo,
    ) -> AuthResult<Vec<String>> {
        let user = self.change(principal).await?;
        let slot = self.guard.admit(client)?;
        self.prove(user.id, code, Expect::Any, slot, client).await?;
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

    /// Deletes the caller's recovery codes. Needs a step-up and a fresh `code`, as
    /// [`MfaService::remove`].
    pub async fn clear(
        &self,
        principal: &Principal,
        code: &str,
        client: &ClientInfo,
    ) -> AuthResult<()> {
        let user = self.change(principal).await?;
        let slot = self.guard.admit(client)?;
        self.prove(user.id, code, Expect::Any, slot, client).await?;
        let deleted = self.repo.delete_codes(user.id).await?;
        tracing::info!(user_id = %user.id, deleted, "rsauth.mfa.recovery-cleared");
        Ok(())
    }

    /// Deletes expired challenges, unconfirmed authenticators older than a day, and failure
    /// records that no longer count; returns how many rows.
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
    /// confirmed authenticator, and a step-up. Returns the account.
    async fn change(&self, principal: &Principal) -> AuthResult<User> {
        self.own(principal)?;
        self.step.check(principal).await?;
        self.require_factor(principal.user_id).await?;
        self.users
            .get(principal.user_id)
            .await?
            .ok_or(AuthError::Unauthorized)
    }

    /// `NotFound` (`Authenticator`) unless the account has a confirmed authenticator.
    async fn require_factor(&self, user: UserId) -> AuthResult<()> {
        if self.repo.factors(user).await?.totp {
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

    /// After a correct second factor: consumes the challenge (`InvalidCode` when another request
    /// did first), and refuses a disabled account and a password changed since the challenge.
    async fn settle(&self, hash: &TokenHash, challenge: &MfaChallenge) -> AuthResult<User> {
        if !self.repo.consume(hash, self.clock.now()).await? {
            return Err(AuthError::InvalidCode);
        }
        let user = self
            .users
            .get(challenge.user_id)
            .await?
            .ok_or(AuthError::InvalidCode)?;
        if user.is_disabled() {
            return Err(AuthError::forbidden("This account is disabled."));
        }
        if challenge.method == AuthMethod::Password {
            let changed = self
                .users
                .find(&user.username)
                .await?
                .and_then(|(found, credential)| (found.id == user.id).then_some(credential))
                .flatten()
                .is_none_or(|credential| credential.changed_at > challenge.created_at);
            if changed {
                tracing::info!(user_id = %user.id, "rsauth.login.superseded");
                return Err(AuthError::InvalidCode);
            }
        }
        Ok(user)
    }

    /// Checks a code under the account's second-step lockout: reserves the check, runs it, and
    /// clears the failures on success or settles the failure (locking at the limit). A failure
    /// also keeps the client's slot.
    async fn prove(
        &self,
        user: UserId,
        code: &str,
        expect: Expect<'_>,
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
                    .unwrap_or_else(|| now + self.config.lock());
                return Err(AuthError::MfaLocked {
                    retry_after_secs: seconds_until(now, until),
                });
            }
        };
        if let Some(kind) = self.attempt(user, code, &expect).await? {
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
        if seen.failed_count < threshold {
            return Err(AuthError::InvalidCode);
        }
        let now = self.clock.now();
        let until = now + self.config.lock();
        if self.repo.lock(user, seen, until).await? {
            tracing::info!(user_id = %user, until = %until, "rsauth.mfa.locked");
        }
        Err(AuthError::MfaLocked {
            retry_after_secs: seconds_until(now, until),
        })
    }

    /// Runs one code check; the kind of factor that passed, or `None`.
    async fn attempt(
        &self,
        user: UserId,
        code: &str,
        expect: &Expect<'_>,
    ) -> AuthResult<Option<FactorKind>> {
        match expect {
            Expect::Enroll(factor) => {
                let Some(code) = totp::read(code) else {
                    return Ok(None);
                };
                Ok(self
                    .totp(factor, code, true)
                    .await?
                    .then_some(FactorKind::Totp))
            }
            Expect::Any => {
                if let Some(code) = totp::read(code) {
                    let factor = self
                        .repo
                        .totp(user)
                        .await?
                        .filter(|factor| factor.confirmed_at.is_some());
                    return match factor {
                        Some(factor) => Ok(self
                            .totp(&factor, code, false)
                            .await?
                            .then_some(FactorKind::Totp)),
                        None => Ok(None),
                    };
                }
                let Some(code) = read_recovery(code) else {
                    return Ok(None);
                };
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
    /// factor's last step, and stores the matching step atomically (confirming the factor when
    /// `confirming`). A secret opened with the previous key is stored again under the current
    /// one.
    async fn totp(&self, factor: &TotpFactor, code: u32, confirming: bool) -> AuthResult<bool> {
        let aad = aad(factor.user_id);
        let mut opened = None;
        for (index, key) in self.config.keys().enumerate() {
            if let Some(secret) = self.crypto.open(key.bytes(), &factor.secret, &aad) {
                opened = Some((secret, index > 0));
                break;
            }
        }
        let Some((secret, previous)) = opened else {
            return Err(AuthError::internal(
                "rsauth.mfa.secret-unreadable",
                "an authenticator secret opens with neither AUTH_MFA_KEY nor AUTH_MFA_KEY_PREVIOUS",
            ));
        };
        let now = totp::step(self.clock.now());
        let skew = i64::from(self.config.skew());
        let matched = (now - skew..=now + skew)
            .filter(|step| *step > factor.last_step)
            .find(|step| totp::code(self.crypto.as_ref(), &secret, *step) == code);
        let Some(step) = matched else {
            return Ok(false);
        };
        let resealed = previous.then(|| self.crypto.seal(self.config.key().bytes(), &secret, &aad));
        if confirming {
            self.repo
                .confirm(factor, step, resealed.as_deref(), self.clock.now())
                .await
        } else {
            self.repo
                .advance(factor.user_id, step, resealed.as_deref())
                .await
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
