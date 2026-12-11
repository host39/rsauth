//! `RecoveryService`: password recovery by email, as an OPAQUE re-registration.
//! [`RecoveryService::forgot`] mails a code and a link to the verified address of an account
//! with a password; either one, once, resets the account to an OPAQUE enrollment
//! ([`RecoveryService::reset_token`], [`RecoveryService::reset_code`]): every session is
//! revoked, the lockout is cleared, and the answer carries an
//! enrollment token with which the client registers the new password
//! (`OpaqueService::enroll_start` and `enroll_finish`). The server never sees the new password.
//! The old password keeps working until the new one is registered, so a recovery left
//! unfinished never locks the person out.
//!
//! `forgot` answers the same for every address, as email sign-in's `start` does: the work that
//! depends on the address runs in the returned [`Delivery`], after the answer. The challenges,
//! the per-mailbox and per-IP limits, the delivery slots, and the failure counts per client IP
//! are email sign-in's.
//!
//! Built by `AuthService::new` only while `password` and `email` are enabled,
//! `AUTH_PASSWORD_RECOVERY_URL` is set (`AuthConfig::recovery`), and the password protocol
//! includes OPAQUE. A reset leaves the account's second factors in place (the next sign-in still
//! asks for one) and cannot recover an end-to-end encrypted vault: its data key needs another
//! slot.

use std::sync::Arc;

use chrono::TimeDelta;

use crate::entities::{ChallengeKey, OpaqueEnrollment, Purpose, read_code};
use crate::error::{AuthError, AuthResult};
use crate::ports::{
    Clock, OpaqueRepository, Ports, SessionRepository, TokenIssuer, UserRepository,
};
use crate::services::email::{Delivery, EmailService, Kind, valid_token};
use crate::services::inputs::Enrollment;
use crate::services::stepup::StepUp;
use crate::values::{ClientInfo, Email, UserId};

pub struct RecoveryService {
    email: Arc<EmailService>,
    users: Arc<dyn UserRepository>,
    records: Arc<dyn OpaqueRepository>,
    tokens: Arc<dyn TokenIssuer>,
    sessions: Arc<dyn SessionRepository>,
    clock: Arc<dyn Clock>,
    /// Ends the account's open second-step challenges after a reset.
    step: StepUp,
    /// How long the enrollment of a reset works: the mail's lifetime, since the person is on
    /// the recovery page already.
    lifetime: TimeDelta,
}

impl RecoveryService {
    /// Needs [`Ports::opaque_records`].
    pub(crate) fn new(ports: &Ports, email: Arc<EmailService>, step: StepUp) -> AuthResult<Self> {
        let Some(records) = ports.opaque_records.clone() else {
            return Err(AuthError::internal(
                "rsauth.recovery.ports-missing",
                "password recovery needs Ports::opaque_records",
            ));
        };
        let lifetime = email.config.ttl();
        Ok(Self {
            email,
            users: ports.users.clone(),
            records,
            tokens: ports.tokens.clone(),
            sessions: ports.sessions.clone(),
            clock: ports.clock.clone(),
            step,
            lifetime,
        })
    }

    /// Starts a recovery for `email`: validates it (`Validation` on `email`) and counts the
    /// start against the client's IP with email sign-in's starts (`RateLimited` over
    /// `AUTH_EMAIL_IP_PER_HOUR`), then returns the [`Delivery`] that mails the code and link.
    /// Answer the client first and run [`Delivery::send`] after (spawn it): the answer must not
    /// depend on the address. The delivery mails only an enabled account with a password whose
    /// verified address `email` is, within the per-mailbox and per-account limit
    /// (`AUTH_EMAIL_PER_HOUR`); it does nothing for any other address.
    pub fn forgot(&self, email: &str, client: &ClientInfo) -> AuthResult<Delivery> {
        self.email.delivery(email, Kind::Recover, client)
    }

    /// Resets the account to an OPAQUE enrollment with the token from a recovery link. An
    /// unknown, expired, used, or superseded token is `InvalidCode` and counts against the
    /// client's IP (`RateLimited` over `AUTH_IP_FAILURE_LIMIT`). Then as
    /// [`RecoveryService::reset_code`].
    pub async fn reset_token(&self, token: &str, client: &ClientInfo) -> AuthResult<Enrollment> {
        let service = &self.email;
        let slot = service.guard.admit(client)?;
        let challenge = if valid_token(token) {
            let hashes = service.token_hashes(token);
            service
                .emails
                .redeem_link(Purpose::Recover, &hashes, self.clock.now())
                .await?
        } else {
            None
        };
        let Some(challenge) = challenge else {
            slot.keep();
            tracing::warn!(ip = ?client.ip(), "rsauth.recovery.token-rejected");
            return Err(AuthError::InvalidCode);
        };
        drop(slot);
        self.reset(challenge.user_id, &challenge.email).await
    }

    /// Resets the account to an OPAQUE enrollment with the address and the `code` from a
    /// recovery mail. Every failure (wrong, expired, used, or superseded code, too many
    /// attempts, an address without an account) is `InvalidCode` and counts against the
    /// client's IP.
    ///
    /// The reset deletes the account's password (OPAQUE record and any classic one), stores a
    /// new enrollment in place of any earlier one, revokes every session, clears the lockout,
    /// and ends open second-step challenges, as an administrator's reset does
    /// (`AdminService::enroll`). The answer's token registers the new password with
    /// `OpaqueService::enroll_start` and `enroll_finish`; it works for the mail's lifetime
    /// (`AUTH_EMAIL_TTL_MINUTES`) and is the only way back in, so hand it to the person only.
    /// Two-factor authentication stays: the next sign-in still asks for the second step. The
    /// address must still be the account's verified address (`InvalidCode` otherwise), and a
    /// disabled account fails with `Forbidden`.
    pub async fn reset_code(
        &self,
        email: &str,
        code: &str,
        client: &ClientInfo,
    ) -> AuthResult<Enrollment> {
        let email = Email::new(email)?;
        let service = &self.email;
        let slot = service.guard.admit(client)?;
        let challenge = match read_code(code) {
            Some(code) => {
                // An unknown address redeems under an account that does not exist, so every
                // address costs the same database work and answers alike.
                let user = match service.emails.account(&email).await? {
                    Some(user) => user.id,
                    None => UserId::generate(),
                };
                let key = ChallengeKey::Recover(user);
                let hashes = service.code_hashes(&key, &code);
                service
                    .emails
                    .redeem(
                        &key,
                        &hashes,
                        self.clock.now(),
                        service.config.max_attempts(),
                    )
                    .await?
            }
            None => None,
        };
        let Some(challenge) = challenge else {
            slot.keep();
            tracing::warn!(ip = ?client.ip(), "rsauth.recovery.code-rejected");
            return Err(AuthError::InvalidCode);
        };
        drop(slot);
        self.reset(challenge.user_id, &challenge.email).await
    }

    /// Resets the account a redeemed challenge belongs to to a new enrollment.
    async fn reset(&self, user: Option<UserId>, email: &Email) -> AuthResult<Enrollment> {
        let Some(user) = user else {
            return Err(AuthError::InvalidCode);
        };
        let Some(mut user) = self.users.get(user).await? else {
            return Err(AuthError::InvalidCode);
        };
        // The address may have changed (or lost its verification) since the mail went out.
        if user.verified_email() != Some(email) {
            tracing::warn!(user_id = %user.id, "rsauth.recovery.address-changed");
            return Err(AuthError::InvalidCode);
        }
        if user.is_disabled() {
            return Err(AuthError::forbidden("This account is disabled."));
        }
        let now = self.clock.now();
        let (token, token_hash) = self.tokens.issue();
        let offer = OpaqueEnrollment {
            user_id: user.id,
            token_hash,
            created_at: now,
            expires_at: now + self.lifetime,
        };
        self.records.offer(&offer).await?;
        self.users.unlock(user.id).await?;
        user.lockout = Default::default();
        let revoked = self.sessions.delete_all(user.id, None).await?;
        self.step.revoke(user.id).await?;
        tracing::info!(user_id = %user.id, revoked, protocol = "opaque", "rsauth.password.recovered");
        Ok(Enrollment {
            user,
            token,
            expires_at: offer.expires_at,
        })
    }
}

#[cfg(test)]
mod tests;
