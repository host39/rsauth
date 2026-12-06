//! `Principal`: the caller of a verified request.

use chrono::{DateTime, Utc};

use crate::error::{AuthError, AuthResult};
use crate::values::{Assurance, AuthMethod, Role, SessionId, UserId, Username};

/// What a verified request carries. `AuthService::verify` builds it from the database on every
/// request (never from a cached claim), so a role change or a disabled account takes effect at
/// once.
///
/// Fields stay readable; outside this crate it is built with [`Principal::new`] or
/// [`Principal::external`] (applications do so in tests), so fields added later do not break
/// that code.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Principal {
    pub user_id: UserId,
    pub username: Username,
    pub role: Role,
    /// The session the request used (password or OpenID Connect sign-in); `None` for a caller
    /// verified by an identity provider's token on every request (Microsoft sign-in), which has
    /// no session to list or revoke.
    pub session_id: Option<SessionId>,
    pub assurance: Assurance,
    /// How the caller proved who they are.
    pub method: AuthMethod,
    /// The account waits for approval ([`crate::User::is_pending`]). The guard refuses such
    /// callers except on routes that admit pending accounts.
    pub pending: bool,
    /// When the caller signed in: the creation of the session the request used. `None` for a
    /// caller without a session (Microsoft sign-in), whose sign-in time RsAuth does not know.
    /// Operations that need a recent sign-in (`EmailService::change`) compare it with
    /// `AUTH_RECENT_SIGNIN_MINUTES`.
    pub signed_in_at: Option<DateTime<Utc>>,
    /// When the session last stepped up to `aal2` with a second factor (ADR-008); `None`
    /// before any step-up. A step-up counts as a recent sign-in.
    pub stepped_up_at: Option<DateTime<Utc>>,
}

impl Principal {
    /// A caller signed in with a password session and one factor ([`Assurance::Aal1`]); see
    /// [`Principal::assurance`].
    pub fn new(user_id: UserId, username: Username, role: Role, session_id: SessionId) -> Self {
        Self {
            user_id,
            username,
            role,
            session_id: Some(session_id),
            assurance: Assurance::Aal1,
            method: AuthMethod::Password,
            pending: false,
            signed_in_at: None,
            stepped_up_at: None,
        }
    }

    /// A caller verified by an identity provider's token (`method`, for example
    /// [`AuthMethod::Microsoft`]), without a session.
    pub fn external(user_id: UserId, username: Username, role: Role, method: AuthMethod) -> Self {
        Self {
            user_id,
            username,
            role,
            session_id: None,
            assurance: Assurance::Aal1,
            method,
            pending: false,
            signed_in_at: None,
            stepped_up_at: None,
        }
    }

    /// The same caller with another assurance level.
    #[must_use]
    pub fn assurance(mut self, assurance: Assurance) -> Self {
        self.assurance = assurance;
        self
    }

    /// The same caller signed in with another method (a session that OpenID Connect sign-in
    /// issued is [`AuthMethod::Oidc`]).
    #[must_use]
    pub fn method(mut self, method: AuthMethod) -> Self {
        self.method = method;
        self
    }

    /// The same caller with its account pending or approved.
    #[must_use]
    pub fn pending(mut self, pending: bool) -> Self {
        self.pending = pending;
        self
    }

    /// The same caller signed in at `at` (the creation of its session).
    #[must_use]
    pub fn signed_in(mut self, at: DateTime<Utc>) -> Self {
        self.signed_in_at = Some(at);
        self
    }

    /// The same caller with a step-up at `at`.
    #[must_use]
    pub fn stepped_up(mut self, at: DateTime<Utc>) -> Self {
        self.stepped_up_at = Some(at);
        self
    }

    /// Whether the caller signed in, or stepped up with a second factor, within `window` before
    /// `now`. A caller without a known sign-in time never has.
    pub fn signed_in_within(&self, window: chrono::TimeDelta, now: DateTime<Utc>) -> bool {
        let recent =
            |at: DateTime<Utc>| at <= now + chrono::TimeDelta::minutes(1) && now - at <= window;
        self.signed_in_at.is_some_and(recent) || self.stepped_up_at.is_some_and(recent)
    }

    /// Whether the caller has `minimum` or a higher role.
    pub fn has_role(&self, minimum: Role) -> bool {
        self.role >= minimum
    }

    /// Fails with [`AuthError::Forbidden`] unless the caller has `minimum` or a higher role.
    pub fn require(&self, minimum: Role) -> AuthResult<()> {
        if self.has_role(minimum) {
            Ok(())
        } else {
            Err(AuthError::forbidden(AuthError::FORBIDDEN))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn principal(role: Role) -> Principal {
        Principal::new(
            UserId::generate(),
            Username::new("alice").expect("valid"),
            role,
            SessionId::generate(),
        )
    }

    #[test]
    fn new_callers_have_one_factor() {
        let caller = principal(Role::User);
        assert_eq!(caller.assurance, Assurance::Aal1);
        assert_eq!(caller.clone().assurance(Assurance::Aal1), caller);
        assert_eq!(caller.method, AuthMethod::Password);
        assert!(caller.session_id.is_some());
        assert!(!caller.pending);
    }

    #[test]
    fn external_callers_have_no_session() {
        let caller = Principal::external(
            UserId::generate(),
            Username::new("alice").expect("valid"),
            Role::User,
            AuthMethod::Microsoft,
        )
        .pending(true);
        assert_eq!(caller.session_id, None);
        assert_eq!(caller.method, AuthMethod::Microsoft);
        assert!(caller.pending);
    }

    #[test]
    fn recent_sign_ins_count_within_the_window() {
        let now = DateTime::UNIX_EPOCH + chrono::TimeDelta::days(1);
        let window = chrono::TimeDelta::minutes(10);
        let caller = principal(Role::User);
        assert_eq!(caller.signed_in_at, None);
        assert!(!caller.signed_in_within(window, now));
        let fresh = caller
            .clone()
            .signed_in(now - chrono::TimeDelta::minutes(10));
        assert!(fresh.signed_in_within(window, now));
        let stale = caller
            .clone()
            .signed_in(now - chrono::TimeDelta::minutes(11));
        assert!(!stale.signed_in_within(window, now));
        // A sign-in time far in the future (a clock jump) is not trusted.
        let ahead = caller.clone().signed_in(now + chrono::TimeDelta::hours(1));
        assert!(!ahead.signed_in_within(window, now));
        // A recent step-up counts as a recent sign-in.
        let stepped = stale.stepped_up(now - chrono::TimeDelta::minutes(2));
        assert!(stepped.signed_in_within(window, now));
        let old_step = caller.stepped_up(now - chrono::TimeDelta::minutes(11));
        assert!(!old_step.signed_in_within(window, now));
    }

    #[test]
    fn higher_roles_pass_lower_checks() {
        let manager = principal(Role::Manager);
        assert!(manager.has_role(Role::User));
        assert!(manager.has_role(Role::Manager));
        assert!(!manager.has_role(Role::Administrator));
        assert!(principal(Role::Administrator).has_role(Role::Manager));
    }

    #[test]
    fn require_fails_with_forbidden() {
        assert!(
            principal(Role::Administrator)
                .require(Role::Administrator)
                .is_ok()
        );
        let error = principal(Role::User)
            .require(Role::Manager)
            .expect_err("too low");
        assert_eq!(error.code(), "FORBIDDEN");
        assert_eq!(error.to_string(), "You do not have permission to do this.");
    }
}
