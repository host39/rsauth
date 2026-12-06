//! `StepUp`: the check every sensitive operation runs while two-factor authentication is on
//! (ADR-008): an account with a confirmed factor needs an `aal2` session that signed in or
//! stepped up recently.
//!
//! The services that hold it (password changes, address changes, administration, the vault, and
//! the factors themselves) never call `MfaService`; they share only this check and its port.

use std::sync::Arc;

use chrono::TimeDelta;

use crate::config::AuthConfig;
use crate::entities::Principal;
use crate::error::{AuthError, AuthResult};
use crate::ports::{Clock, MfaRepository, Ports};
use crate::values::Assurance;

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
    /// sign-in), for an `aal2` session that signed in or stepped up within
    /// `AUTH_RECENT_SIGNIN_MINUTES`, and for accounts without a confirmed factor. Otherwise
    /// `StepUpRequired`.
    pub(crate) async fn check(&self, principal: &Principal) -> AuthResult<()> {
        let mfa = match &self.state {
            State::Off => return Ok(()),
            State::On(mfa) => mfa,
            State::Missing => {
                return Err(AuthError::internal(
                    "rsauth.mfa.ports-missing",
                    "two-factor authentication needs Ports::mfa and Ports::mfa_crypto",
                ));
            }
        };
        let covered = self
            .config
            .mfa()
            .is_some_and(|settings| settings.covers(principal.method));
        if !covered {
            return Ok(());
        }
        if principal.assurance >= Assurance::Aal2
            && principal.signed_in_within(self.recent, self.clock.now())
        {
            return Ok(());
        }
        if mfa.factors(principal.user_id).await?.any() {
            tracing::info!(user_id = %principal.user_id, "rsauth.mfa.step-up-required");
            return Err(AuthError::StepUpRequired);
        }
        Ok(())
    }
}
