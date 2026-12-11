//! `User`, the inputs that create or change one, and the rules every `UserRepository` applies
//! inside its transaction (first-administrator decision, last-administrator guard).

use chrono::{DateTime, Utc};

use crate::config::Signups;
use crate::entities::lockout::Lockout;
use crate::error::{AuthError, AuthResult};
use crate::values::{DisplayName, Email, Role, UserId, Username};

/// An account.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct User {
    pub id: UserId,
    pub username: Username,
    pub display_name: DisplayName,
    pub role: Role,
    /// Set means the account cannot sign in and its sessions stop verifying.
    pub disabled_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub lockout: Lockout,
    /// Set means the account is tentative: a first sign-in with an identity provider created it,
    /// and it waits for the application or an administrator to approve it. The guard refuses it
    /// except on routes that admit pending accounts.
    pub pending_since: Option<DateTime<Utc>>,
    /// The account's email address, lowercase. It selects the account for email sign-in only
    /// while [`User::email_verified_at`] is set ([`User::verified_email`]).
    pub email: Option<Email>,
    /// When the owner proved they read mail sent to [`User::email`].
    pub email_verified_at: Option<DateTime<Utc>>,
}

impl User {
    /// The email address, while it is verified.
    pub fn verified_email(&self) -> Option<&Email> {
        self.email
            .as_ref()
            .filter(|_| self.email_verified_at.is_some())
    }

    pub fn is_disabled(&self) -> bool {
        self.disabled_at.is_some()
    }

    /// Whether the account still waits for approval ([`User::pending_since`]).
    pub fn is_pending(&self) -> bool {
        self.pending_since.is_some()
    }

    /// An approved administrator that is not disabled: the kind the last-administrator guard
    /// protects, and whose existence ends first-run setup.
    pub fn is_active_administrator(&self) -> bool {
        self.role == Role::Administrator && !self.is_disabled() && !self.is_pending()
    }

    /// This user with `patch` applied at `at`. Disabling an already disabled account keeps the
    /// original `disabled_at`.
    #[must_use]
    pub fn patched(&self, patch: &UserPatch, at: DateTime<Utc>) -> Self {
        let disabled_at = match patch.disabled {
            Some(true) => self.disabled_at.or(Some(at)),
            Some(false) => None,
            None => self.disabled_at,
        };
        Self {
            display_name: patch
                .display_name
                .clone()
                .unwrap_or_else(|| self.display_name.clone()),
            role: patch.role.unwrap_or(self.role),
            disabled_at,
            pending_since: if patch.approve {
                None
            } else {
                self.pending_since
            },
            updated_at: at,
            ..self.clone()
        }
    }

    /// The last-administrator guard: changing this user into `next` (or deleting it, `None`)
    /// must leave at least one enabled administrator. `others` is the number of enabled
    /// administrators besides this user, counted inside the same transaction as the change.
    pub fn ensure_admin_remains(&self, next: Option<&User>, others: u64) -> AuthResult<()> {
        let stays = next.is_some_and(User::is_active_administrator);
        if self.is_active_administrator() && !stays && others == 0 {
            return Err(AuthError::LastAdministrator);
        }
        Ok(())
    }
}

/// A user to insert. `UserRepository::register` ignores `role`: the role comes from
/// [`RegisterPolicy::decide`] inside the repository lock.
#[derive(Clone, Debug)]
pub struct NewUser {
    pub id: UserId,
    pub username: Username,
    pub display_name: DisplayName,
    pub role: Role,
    pub created_at: DateTime<Utc>,
}

/// The fields `UserRepository::update` may change. Unset fields keep their stored value, so two
/// concurrent changes to different fields do not overwrite each other.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct UserPatch {
    pub display_name: Option<DisplayName>,
    pub role: Option<Role>,
    pub disabled: Option<bool>,
    /// Approves a pending account (clears [`User::pending_since`]); no effect on others.
    pub approve: bool,
}

impl UserPatch {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// What `OpaqueService::register_finish` decided before the repository lock: who may register
/// (`AUTH_REGISTRATION`) and whether the caller presented the right setup token. The repository
/// counts the active administrators again inside its lock and calls [`RegisterPolicy::decide`],
/// so two concurrent first registrations produce exactly one administrator.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RegisterPolicy {
    pub registration: Signups,
    pub setup_token_ok: bool,
}

/// What [`RegisterPolicy::decide`] admits a new self-registered account as.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Admission {
    pub role: Role,
    /// The account waits for approval ([`User::pending_since`] set at its creation).
    pub pending: bool,
}

impl RegisterPolicy {
    /// How a new self-registered account is admitted, given the number of active administrators
    /// ([`User::is_active_administrator`]) that `administrators` counts. While there is none
    /// (first-run setup), the account becomes an active administrator and needs the setup token;
    /// afterwards registration must be `pending` (a pending plain user) or `open` (an active
    /// plain user).
    pub fn decide(&self, administrators: u64) -> AuthResult<Admission> {
        if administrators == 0 {
            return if self.setup_token_ok {
                Ok(Admission {
                    role: Role::Administrator,
                    pending: false,
                })
            } else {
                Err(AuthError::SetupRequired)
            };
        }
        match self.registration {
            Signups::Off => Err(AuthError::RegistrationClosed),
            Signups::Pending => Ok(Admission {
                role: Role::User,
                pending: true,
            }),
            _ => Ok(Admission {
                role: Role::User,
                pending: false,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(role: Role) -> User {
        let now = DateTime::UNIX_EPOCH;
        User {
            id: UserId::generate(),
            username: Username::new("alice").expect("valid"),
            display_name: DisplayName::new("Alice").expect("valid"),
            role,
            disabled_at: None,
            created_at: now,
            updated_at: now,
            lockout: Lockout::default(),
            pending_since: None,
            email: None,
            email_verified_at: None,
        }
    }

    #[test]
    fn first_registration_needs_the_setup_token() {
        let without = RegisterPolicy {
            registration: Signups::Open,
            setup_token_ok: false,
        };
        assert!(matches!(without.decide(0), Err(AuthError::SetupRequired)));
        let with = RegisterPolicy {
            registration: Signups::Pending,
            setup_token_ok: true,
        };
        let first = with.decide(0).expect("first");
        assert_eq!(first.role, Role::Administrator);
        assert!(!first.pending);
    }

    #[test]
    fn later_registrations_follow_the_registration_setting() {
        let closed = RegisterPolicy {
            registration: Signups::Off,
            setup_token_ok: true,
        };
        assert!(matches!(
            closed.decide(1),
            Err(AuthError::RegistrationClosed)
        ));
        let pending = RegisterPolicy {
            registration: Signups::Pending,
            setup_token_ok: true,
        };
        let admitted = pending.decide(3).expect("pending");
        assert_eq!(admitted.role, Role::User);
        assert!(admitted.pending);
        let open = RegisterPolicy {
            registration: Signups::Open,
            setup_token_ok: true,
        };
        let admitted = open.decide(3).expect("open");
        assert_eq!(admitted.role, Role::User);
        assert!(!admitted.pending);
    }

    #[test]
    fn patches_only_the_given_fields() {
        let at = DateTime::UNIX_EPOCH + chrono::TimeDelta::hours(1);
        let before = user(Role::User);
        let after = before.patched(
            &UserPatch {
                role: Some(Role::Manager),
                ..UserPatch::default()
            },
            at,
        );
        assert_eq!(after.role, Role::Manager);
        assert_eq!(after.display_name, before.display_name);
        assert_eq!(after.updated_at, at);
        assert!(!after.is_disabled());
    }

    #[test]
    fn disabling_keeps_the_first_timestamp() {
        let disable = UserPatch {
            disabled: Some(true),
            ..UserPatch::default()
        };
        let first = DateTime::UNIX_EPOCH + chrono::TimeDelta::hours(1);
        let later = first + chrono::TimeDelta::hours(1);
        let disabled = user(Role::User).patched(&disable, first);
        assert_eq!(disabled.disabled_at, Some(first));
        assert_eq!(disabled.patched(&disable, later).disabled_at, Some(first));
        let enable = UserPatch {
            disabled: Some(false),
            ..UserPatch::default()
        };
        assert_eq!(disabled.patched(&enable, later).disabled_at, None);
        assert!(UserPatch::default().is_empty());
        assert!(!enable.is_empty());
    }

    #[test]
    fn guards_the_last_enabled_administrator() {
        let admin = user(Role::Administrator);
        let demoted = admin.patched(
            &UserPatch {
                role: Some(Role::Manager),
                ..UserPatch::default()
            },
            admin.created_at,
        );
        let disabled = admin.patched(
            &UserPatch {
                disabled: Some(true),
                ..UserPatch::default()
            },
            admin.created_at,
        );
        for next in [Some(&demoted), Some(&disabled), None] {
            assert!(matches!(
                admin.ensure_admin_remains(next, 0),
                Err(AuthError::LastAdministrator)
            ));
            assert!(admin.ensure_admin_remains(next, 1).is_ok());
        }
        // Renaming the last administrator is fine.
        assert!(admin.ensure_admin_remains(Some(&admin), 0).is_ok());
        // Removing someone who is not an enabled administrator never trips the guard.
        assert!(user(Role::User).ensure_admin_remains(None, 0).is_ok());
        assert!(disabled.ensure_admin_remains(None, 0).is_ok());
    }

    #[test]
    fn pending_administrators_do_not_count() {
        let mut pending = user(Role::Administrator);
        pending.pending_since = Some(pending.created_at);
        assert!(pending.is_pending());
        assert!(!pending.is_active_administrator());
        assert!(pending.ensure_admin_remains(None, 0).is_ok());
    }

    #[test]
    fn approving_clears_the_pending_state_only() {
        let mut pending = user(Role::User);
        pending.pending_since = Some(pending.created_at);
        let at = pending.created_at + chrono::TimeDelta::hours(1);
        let approve = UserPatch {
            approve: true,
            ..UserPatch::default()
        };
        assert!(!approve.is_empty());
        let approved = pending.patched(&approve, at);
        assert!(!approved.is_pending());
        assert_eq!(approved.role, Role::User);
        assert!(pending.patched(&UserPatch::default(), at).is_pending());
    }
}
