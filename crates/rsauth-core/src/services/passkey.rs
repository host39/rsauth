//! `PasskeyService`: the `passkey` sign-in method (ADR-015). A discoverable security key or
//! passkey that verifies the user signs in on its own, without a username, for a session with
//! methods `{passkey}` at `aal2`.
//!
//! [`PasskeyService::begin`] opens a ceremony that belongs to no account yet (usernameless:
//! `allowCredentials` is empty, so `mediation: "conditional"` works) and returns a token that
//! names it; [`PasskeyService::finish`] takes the ceremony once and checks the assertion of the
//! credential it names. The keys are the security keys of two-factor authentication registered
//! as sign-in passkeys (`MfaService::register` with `passkey`), so the method needs `AUTH_MFA`
//! and `AUTH_MFA_WEBAUTHN`. An assertion whose signature does not verify counts against the
//! client's IP only; one that verifies but breaks a rule (user verification, the user handle,
//! the backup eligibility, the signature counter) also counts toward the account's second-step
//! lockout, which never refuses an assertion that passes.
//!
//! Built by `AuthService::new` only while `passkey` is enabled (`AUTH_METHODS`). While it is
//! not, nothing in this module runs: no route reaches it, its ports are never called, and the
//! sessions it issued no longer verify.

#[cfg(test)]
mod tests;

use std::sync::Arc;

use chrono::TimeDelta;

use crate::config::{AuthConfig, WebAuthnConfig};
use crate::entities::{Assertion, PasskeyChallenge, RequestOptions};
use crate::error::{AuthError, AuthResult};
use crate::ports::{Clock, MfaCrypto, PasskeyRepository, Ports, TokenIssuer, UserRepository};
use crate::services::guard::{LoginGuard, Slot};
use crate::services::inputs::{PasskeyStart, SignedIn};
use crate::services::mfa::MfaService;
use crate::services::sessions::SessionService;
use crate::values::{Assurance, AuthMethod, ClientInfo};

/// How long a ceremony stays open; also the `timeout` the browser gets.
const CEREMONY: TimeDelta = TimeDelta::minutes(5);
/// Longest token accepted from a client (issued tokens are 43 characters).
const MAX_TOKEN_CHARS: usize = 128;

pub struct PasskeyService {
    keys: Arc<dyn PasskeyRepository>,
    users: Arc<dyn UserRepository>,
    tokens: Arc<dyn TokenIssuer>,
    crypto: Arc<dyn MfaCrypto>,
    clock: Arc<dyn Clock>,
    sessions: Arc<SessionService>,
    /// The assertion check, and the second-step lockout its rule failures count toward.
    mfa: Arc<MfaService>,
    /// Failed sign-ins per client IP (shared limit with wrong passwords, own counts).
    guard: LoginGuard,
    config: WebAuthnConfig,
}

impl PasskeyService {
    /// Needs [`Ports::passkeys`] and [`Ports::mfa_crypto`] and the two-factor service with
    /// security keys on (`AUTH_MFA_WEBAUTHN`).
    pub(crate) fn new(
        ports: &Ports,
        config: &AuthConfig,
        settings: &WebAuthnConfig,
        sessions: Arc<SessionService>,
        mfa: Arc<MfaService>,
    ) -> AuthResult<Self> {
        let (Some(keys), Some(crypto)) = (ports.passkeys.clone(), ports.mfa_crypto.clone()) else {
            return Err(AuthError::internal(
                "rsauth.passkey.ports-missing",
                "passkey sign-in needs Ports::passkeys and Ports::mfa_crypto",
            ));
        };
        if !mfa.webauthn() {
            return Err(AuthError::internal(
                "rsauth.passkey.ports-missing",
                "passkey sign-in needs security keys (AUTH_MFA_WEBAUTHN)",
            ));
        }
        Ok(Self {
            keys,
            users: ports.users.clone(),
            tokens: ports.tokens.clone(),
            crypto,
            clock: ports.clock.clone(),
            sessions,
            mfa,
            guard: LoginGuard::new(ports.users.clone(), ports.clock.clone(), config),
            config: settings.clone(),
        })
    }

    /// Starts a passkey sign-in: stores a ceremony with a random 32-byte challenge for 5 minutes
    /// and returns its token and the options for `navigator.credentials.get` (no
    /// `allowCredentials`, user verification required). Nothing in the answer depends on an
    /// account. `RateLimited` while the client is over its failure limit.
    pub async fn begin(&self, client: &ClientInfo) -> AuthResult<PasskeyStart> {
        drop(self.guard.admit(client)?);
        let now = self.clock.now();
        let (token, token_hash) = self.tokens.issue();
        let challenge = PasskeyChallenge {
            token_hash,
            challenge: self.crypto.random().to_vec(),
            created_at: now,
            expires_at: now + CEREMONY,
        };
        self.keys.issue(&challenge).await?;
        let options = RequestOptions {
            challenge: challenge.challenge,
            rp_id: self.config.rp_id().to_owned(),
            allow: Vec::new(),
            user_verification: true,
            timeout_ms: u32::try_from(CEREMONY.num_milliseconds()).unwrap_or(u32::MAX),
        };
        Ok(PasskeyStart {
            token,
            options,
            expires_at: challenge.expires_at,
        })
    }

    /// Finishes a passkey sign-in with the token [`PasskeyService::begin`] returned and the
    /// browser's assertion: takes the ceremony (once), finds the sign-in passkey the assertion
    /// names, and checks it (the challenge, an origin in `AUTH_WEBAUTHN_ORIGINS`, the relying
    /// party id, user presence and verification, the signature, the user handle, the backup
    /// eligibility, and the signature counter). The answer is a session with methods
    /// `{passkey}` at `aal2`; no second step follows.
    ///
    /// `PasskeyRejected` for every failure: an unknown, expired, or spent ceremony, a credential
    /// that is not a sign-in passkey, or an assertion that does not pass, all counted against
    /// the client's IP. An assertion whose signature verifies but that breaks a rule also counts
    /// toward the account's second-step lockout; the lockout never refuses an assertion that
    /// passes, and this route never answers `MfaLocked`. `Forbidden` for a disabled account. A
    /// key removed while the session was created (an administrator's reset) withdraws it
    /// (`PasskeyRejected`). A pending account signs in as with a password, and its session is
    /// marked pending.
    pub async fn finish(
        &self,
        token: &str,
        assertion: &Assertion,
        client: &ClientInfo,
    ) -> AuthResult<SignedIn> {
        let slot = self.guard.admit(client)?;
        if token.is_empty() || token.len() > MAX_TOKEN_CHARS {
            return Err(reject(slot, client, "challenge"));
        }
        let hash = self.tokens.hash(token);
        let Some(ceremony) = self.keys.redeem(&hash, self.clock.now()).await? else {
            return Err(reject(slot, client, "challenge"));
        };
        let key = self
            .keys
            .find(&assertion.credential_id)
            .await?
            .filter(|key| key.sign_in);
        let Some(key) = key else {
            return Err(reject(slot, client, "unknown-credential"));
        };
        let user_id = key.user_id;
        if !self
            .mfa
            .sign_in_key(&key, &ceremony.challenge, assertion)
            .await?
        {
            return Err(reject(slot, client, "assertion"));
        }
        drop(slot);
        let Some(user) = self.users.get(user_id).await? else {
            return Err(AuthError::PasskeyRejected);
        };
        if user.is_disabled() {
            return Err(AuthError::forbidden("This account is disabled."));
        }
        let signed = self
            .sessions
            .establish(user, vec![AuthMethod::Passkey], Assurance::Aal2, client)
            .await?;
        // A change that landed meanwhile withdraws the session: the account disabled, or the
        // key removed (an administrator's reset revokes the sessions it finds, not this one).
        let current = self.users.get(user_id).await?;
        if current.as_ref().is_none_or(|user| user.is_disabled()) {
            self.sessions.withdraw(&signed).await?;
            return Err(AuthError::forbidden("This account is disabled."));
        }
        let held = self.keys.find(&assertion.credential_id).await?;
        if !held.is_some_and(|held| held.id == key.id && held.sign_in) {
            self.sessions.withdraw(&signed).await?;
            tracing::warn!(user_id = %user_id, ip = ?client.ip(), reason = "removed", "rsauth.passkey.rejected");
            return Err(AuthError::PasskeyRejected);
        }
        tracing::info!(
            user_id = %signed.user.id,
            ip = ?client.ip(),
            method = %AuthMethod::Passkey,
            "rsauth.login.succeeded"
        );
        Ok(signed)
    }

    /// Deletes expired sign-in ceremonies; returns how many.
    pub async fn purge(&self) -> AuthResult<u64> {
        self.keys.purge(self.clock.now()).await
    }
}

/// Fails a sign-in: counted against the client's IP, answered
/// `PasskeyRejected`, and logged with the reason (never the credential or the token).
fn reject(slot: Slot<'_>, client: &ClientInfo, reason: &'static str) -> AuthError {
    slot.keep();
    tracing::warn!(ip = ?client.ip(), reason, "rsauth.passkey.rejected");
    AuthError::PasskeyRejected
}
