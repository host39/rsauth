//! `StepUp`: the check every sensitive operation runs while two-factor authentication is on
//! (ADR-008): an account with a confirmed factor needs an `aal2` session that signed in or
//! stepped up recently, and an account whose role requires a factor needs one first. It also
//! closes the account's open second-step challenges when sessions are revoked for security
//! reasons.
//!
//! The services that hold it (password changes, address changes, administration, the vault,
//! sessions, and the factors themselves) never call `MfaService`; they share only this check and
//! its port.

use std::sync::Arc;

use chrono::TimeDelta;

use crate::config::AuthConfig;
use crate::entities::Principal;
use crate::error::{AuthError, AuthResult};
use crate::ports::{Clock, MfaRepository, Ports};
use crate::values::{Assurance, UserId};

#[derive(Clone)]
enum State {
    /// `AUTH_MFA` is off: every caller passes without a read.
    Off,
    On(Arc<dyn MfaRepository>),
    /// On, but [`Ports::mfa`] is missing. `MfaService` refuses to start in that case, so this
    /// only shows when a service is built on its own.
    Missing,
}

#[derive(Clone)]
pub(crate) struct StepUp {
    state: State,
    clock: Arc<dyn Clock>,
    recent: TimeDelta,
    config: AuthConfig,
}

impl StepUp {
    pub(crate) fn new(ports: &Ports, config: &AuthConfig) -> Self {
        let state = match (config.mfa(), &ports.mfa) {
            (None, _) => State::Off,
            (Some(_), Some(mfa)) => State::On(mfa.clone()),
            (Some(_), None) => State::Missing,
        };
        Self {
            state,
            clock: ports.clock.clone(),
            recent: config.recent_sign_in(),
            config: config.clone(),
        }
    }

    /// Passes while MFA is off, for callers MFA does not cover (Microsoft and OpenID Connect
    /// sign-in), and for an `aal2` session that signed in or stepped up within
    /// `AUTH_RECENT_SIGNIN_MINUTES`. Otherwise an account with a confirmed factor fails with
    /// `StepUpRequired`, an account without one whose role is in `AUTH_MFA_REQUIRED_ROLES` with
    /// `MfaEnrollmentRequired` (it enrolls first, which needs no step-up), and any other account
    /// passes.
    pub(crate) async fn check(&self, principal: &Principal) -> AuthResult<()> {
        self.gate(principal, true).await
    }

    /// The check of administrator reads: the caller's session must meet the sign-in policy as
    /// it stands now, at any age. Passes as [`StepUp::check`] does, but for an `aal2` session
    /// however long ago it signed in or stepped up; so an account of a role in
    /// `AUTH_MFA_REQUIRED_ROLES` (or one with a confirmed factor) whose session predates the
    /// policy fails with `MfaEnrollmentRequired` (or `StepUpRequired`) until it enrolls or steps
    /// up, while a two-factor session does not need a fresh step-up for every read.
    pub(crate) async fn assure(&self, principal: &Principal) -> AuthResult<()> {
        self.gate(principal, false).await
    }

    /// [`StepUp::check`] (`recent` set) and [`StepUp::assure`].
    async fn gate(&self, principal: &Principal, recent: bool) -> AuthResult<()> {
        let Some(mfa) = self.repo()? else {
            return Ok(());
        };
        let Some(settings) = self
            .config
            .mfa()
            .filter(|settings| settings.covers(principal.method))
        else {
            return Ok(());
        };
        if principal.assurance >= Assurance::Aal2
            && (!recent || principal.signed_in_within(self.recent, self.clock.now()))
        {
            return Ok(());
        }
        if mfa.factors(principal.user_id).await?.any() {
            tracing::info!(user_id = %principal.user_id, "rsauth.mfa.step-up-required");
            return Err(AuthError::StepUpRequired);
        }
        if settings.requires(principal.role) {
            tracing::info!(user_id = %principal.user_id, "rsauth.mfa.enrollment-required");
            return Err(AuthError::MfaEnrollmentRequired);
        }
        Ok(())
    }

    /// Deletes the account's second-step challenges, so a first step that passed before a
    /// password change, a reset, or an administrator's change cannot finish after it. Does
    /// nothing while MFA is off.
    pub(crate) async fn revoke(&self, user: UserId) -> AuthResult<()> {
        if let Some(mfa) = self.repo()? {
            let revoked = mfa.revoke_challenges(user).await?;
            if revoked > 0 {
                tracing::info!(user_id = %user, revoked, "rsauth.mfa.challenges-revoked");
            }
        }
        Ok(())
    }

    /// The repository while MFA is on, `None` while it is off.
    fn repo(&self) -> AuthResult<Option<&Arc<dyn MfaRepository>>> {
        match &self.state {
            State::Off => Ok(None),
            State::On(mfa) => Ok(Some(mfa)),
            State::Missing => Err(AuthError::internal(
                "rsauth.mfa.ports-missing",
                "two-factor authentication needs Ports::mfa and Ports::mfa_crypto",
            )),
        }
    }
}
