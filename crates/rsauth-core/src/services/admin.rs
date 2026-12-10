//! `AdminService`: account administration. Every operation requires an administrator.
//!
//! The operations that belong to password sign-in (creating an account with a temporary
//! password, resetting a password, unlocking) hold the password hasher only while `password` is
//! enabled with the classic protocol; otherwise they fail before any password code runs. While
//! the protocol is `opaque` (ADR-011) the server cannot set a password: create and reset fail
//! validation, and unlock still works (the lockout covers OPAQUE sign-in too). While it is
//! `both`, a reset deletes the account's OPAQUE record, so the temporary password is the only
//! one. Sessions belong to the methods
//! that issue them (password and OpenID Connect sign-in): changes revoke them only while one of
//! those is enabled (while neither is, no session verifies anyway).

use std::sync::Arc;

use chrono::{DateTime, Utc};

use crate::config::AuthConfig;
use crate::entities::{Lockout, NewPassword, NewUser, Principal, User, UserPatch};
use crate::error::{AuthError, AuthResult};
use crate::ports::{
    Clock, OpaqueRepository, PasswordHasher, Ports, SessionRepository, UserRepository,
};
use crate::services::inputs::{NewAccount, UserChanges};
use crate::services::stepup::StepUp;
use crate::values::{AuthMethod, Page, Role, UserId};

pub struct AdminService {
    users: Arc<dyn UserRepository>,
    clock: Arc<dyn Clock>,
    /// Whether password sign-in is enabled (its lockout can be unlocked).
    password: bool,
    /// Present only while password sign-in is enabled with the classic protocol.
    hasher: Option<Arc<dyn PasswordHasher>>,
    /// OPAQUE records, while the password protocol includes OPAQUE: a reset removes them.
    records: Option<Arc<dyn OpaqueRepository>>,
    /// Present only while a method that issues sessions (password, OpenID Connect) is enabled.
    sessions: Option<Arc<dyn SessionRepository>>,
    /// The step-up check of administrator writes and reads while `AUTH_MFA` is on.
    step: StepUp,
}

impl AdminService {
    /// Administration over `ports`, with the password operations only while `config` enables
    /// password sign-in. While two-factor authentication is on, writes (create, update,
    /// approve, delete, unlock) need a step-up from an administrator with a second factor, and
    /// reads (list, get) a session that meets the sign-in policy.
    pub fn new(ports: Ports, config: &AuthConfig) -> Self {
        let password = config.enabled(AuthMethod::Password);
        let protocol = config.password_protocol();
        let step = StepUp::new(&ports, config);
        Self {
            step,
            password,
            hasher: (password && protocol.classic()).then_some(ports.hasher),
            records: if password && protocol.opaque() {
                ports.opaque_records
            } else {
                None
            },
            sessions: config.sessions().then_some(ports.sessions),
            users: ports.users,
            clock: ports.clock,
        }
    }

    /// A page of accounts ordered by username, plus the total count. While two-factor
    /// authentication is on, the administrator's session must meet the sign-in policy: an
    /// administrator with a factor needs an `aal2` session (`StepUpRequired`), and one without a
    /// factor whose role requires one enrolls first (`MfaEnrollmentRequired`); unlike writes, an
    /// `aal2` session of any age passes.
    pub async fn list(&self, actor: &Principal, page: Page) -> AuthResult<(Vec<User>, u64)> {
        administrator(actor)?;
        self.step.assure(actor).await?;
        self.users.list(page).await
    }

    /// One account; the administrator's session is checked as for [`AdminService::list`].
    pub async fn get(&self, actor: &Principal, id: UserId) -> AuthResult<User> {
        administrator(actor)?;
        self.step.assure(actor).await?;
        self.fetch(id).await
    }

    /// Creates an account with a temporary password and any role. `MethodDisabled` while
    /// password sign-in is off, and a validation error on `temporaryPassword` while it runs
    /// OPAQUE only.
    pub async fn create(&self, actor: &Principal, account: NewAccount) -> AuthResult<User> {
        administrator(actor)?;
        self.step.check(actor).await?;
        let hasher = self.hasher("temporaryPassword")?;
        let now = self.clock.now();
        let hash = hasher.hash(&account.password).await?;
        let user = self
            .users
            .create(
                NewUser {
                    id: UserId::generate(),
                    username: account.username,
                    display_name: account.display_name,
                    role: account.role,
                    created_at: now,
                },
                NewPassword {
                    hash,
                    changed_at: now,
                },
            )
            .await?;
        tracing::info!(
            actor_id = %actor.user_id,
            user_id = %user.id,
            role = %user.role,
            "rsauth.admin.user-created"
        );
        Ok(user)
    }

    /// Changes display name, role, disabled state, or password. Any change revokes every session
    /// of that user (the actor's own included, when they change themselves) and, while
    /// `AUTH_MFA` is on, its open second-step challenges, and a password reset also unlocks the
    /// account. Refuses to demote or disable the last enabled administrator
    /// (`LastAdministrator`). Without changes, returns the user untouched. A password reset while
    /// password sign-in is off fails validation on `password` before anything changes.
    pub async fn update(
        &self,
        actor: &Principal,
        id: UserId,
        changes: UserChanges,
    ) -> AuthResult<User> {
        administrator(actor)?;
        self.step.check(actor).await?;
        if changes.is_empty() {
            return self.fetch(id).await;
        }
        let UserChanges { patch, password } = changes;
        let now = self.clock.now();
        let hash = match &password {
            Some(password) => {
                let hasher = self.hasher("password").map_err(|error| match error {
                    AuthError::MethodDisabled { .. } => {
                        AuthError::validation("password", "Password sign-in is not enabled.")
                    }
                    other => other,
                })?;
                Some(hasher.hash(password).await?)
            }
            None => None,
        };
        let mut user = if patch.is_empty() {
            self.fetch(id).await?
        } else {
            self.users.update(id, &patch, now).await?
        };
        if let Some(hash) = hash {
            self.reset_password(actor, &mut user, hash, now).await?;
        }
        let revoked = match &self.sessions {
            Some(sessions) => sessions.delete_all(id, None).await?,
            None => 0,
        };
        self.step.revoke(id).await?;
        tracing::info!(
            actor_id = %actor.user_id,
            user_id = %id,
            revoked,
            "rsauth.admin.user-updated"
        );
        Ok(user)
    }

    /// Stores the new password hash and unlocks the account.
    async fn reset_password(
        &self,
        actor: &Principal,
        user: &mut User,
        hash: String,
        at: DateTime<Utc>,
    ) -> AuthResult<()> {
        self.drop_record(actor, user.id).await?;
        self.users.set_password(user.id, hash, at).await?;
        self.users.unlock(user.id).await?;
        if !user.lockout.is_clear() {
            tracing::info!(user_id = %user.id, by = %actor.user_id, "rsauth.login.unlocked");
        }
        user.lockout = Lockout::default();
        tracing::info!(user_id = %user.id, by = %actor.user_id, "rsauth.admin.password-reset");
        Ok(())
    }

    /// Deletes the account's OPAQUE record before a reset to a classic password. It goes first:
    /// a failure in between leaves the old classic password, never the old OPAQUE one beside
    /// the temporary password.
    async fn drop_record(&self, actor: &Principal, user: UserId) -> AuthResult<()> {
        if let Some(records) = &self.records
            && records.delete(user).await?
        {
            tracing::info!(user_id = %user, by = %actor.user_id, "rsauth.opaque.record-removed");
        }
        Ok(())
    }

    /// Clears the account's lockout so the user can sign in again at once. `MethodDisabled`
    /// while password sign-in (whose brute-force protection locks accounts) is off.
    pub async fn unlock(&self, actor: &Principal, id: UserId) -> AuthResult<()> {
        administrator(actor)?;
        self.step.check(actor).await?;
        if !self.password {
            return Err(AuthError::MethodDisabled {
                method: AuthMethod::Password.as_str(),
            });
        }
        self.fetch(id).await?;
        self.users.unlock(id).await?;
        tracing::info!(user_id = %id, by = %actor.user_id, "rsauth.login.unlocked");
        Ok(())
    }

    /// Approves a pending account, so it can use the application. An account that is not
    /// pending is returned unchanged.
    pub async fn approve(&self, actor: &Principal, id: UserId) -> AuthResult<User> {
        administrator(actor)?;
        self.step.check(actor).await?;
        let user = self.fetch(id).await?;
        if !user.is_pending() {
            return Ok(user);
        }
        let patch = UserPatch {
            approve: true,
            ..UserPatch::default()
        };
        let user = self.users.update(id, &patch, self.clock.now()).await?;
        tracing::info!(actor_id = %actor.user_id, user_id = %id, "rsauth.admin.user-approved");
        Ok(user)
    }

    /// Deletes the account with its credential and sessions. Refuses to delete the last enabled
    /// administrator (`LastAdministrator`).
    pub async fn delete(&self, actor: &Principal, id: UserId) -> AuthResult<()> {
        administrator(actor)?;
        self.step.check(actor).await?;
        if !self.users.delete(id).await? {
            return Err(AuthError::not_found("User"));
        }
        tracing::info!(actor_id = %actor.user_id, user_id = %id, "rsauth.admin.user-deleted");
        Ok(())
    }

    async fn fetch(&self, id: UserId) -> AuthResult<User> {
        self.users
            .get(id)
            .await?
            .ok_or(AuthError::not_found("User"))
    }

    /// The password hasher: `MethodDisabled` while password sign-in is off, and a validation
    /// error on `field` while it runs OPAQUE only (the server never sees a password then).
    fn hasher(&self, field: &str) -> AuthResult<&Arc<dyn PasswordHasher>> {
        match &self.hasher {
            Some(hasher) => Ok(hasher),
            None if self.password => Err(AuthError::validation(
                field,
                "Passwords on this server use OPAQUE, so the server cannot set one.",
            )),
            None => Err(AuthError::MethodDisabled {
                method: AuthMethod::Password.as_str(),
            }),
        }
    }
}

#[cfg(test)]
mod tests;

/// Refuses callers below administrator (`Forbidden`) and pending accounts whatever their role
/// (`AccountPending`): code that identifies callers with `AuthService::identify`, which admits
/// pending accounts, must not reach the administration through them.
fn administrator(actor: &Principal) -> AuthResult<()> {
    if actor.pending {
        return Err(AuthError::AccountPending);
    }
    actor.require(Role::Administrator)
}
