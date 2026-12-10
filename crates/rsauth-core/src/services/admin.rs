//! `AdminService`: account administration. Every operation requires an administrator.
//!
//! The operations that belong to password sign-in (creating an account with a temporary
//! password, resetting a password, unlocking) hold the password hasher only while `password` is
//! enabled with the classic protocol; otherwise they fail before any password code runs. While
//! the protocol includes OPAQUE (ADR-011), administrators invite accounts and reset passwords
//! with enrollments instead ([`AdminService::invite`], [`AdminService::enroll`]): a single-use
//! token with which the person registers an OPAQUE password, so the server never sees one.
//! While the protocol is `opaque`, the temporary-password operations fail with
//! `ProtocolDisabled`; unlock still works (the lockout covers OPAQUE sign-in too). While it is
//! `both`, a reset to a temporary password deletes the account's OPAQUE record in the same
//! transaction, so the temporary password is the only one. Sessions belong to the methods that
//! issue them (password and OpenID Connect sign-in): changes revoke them only while one of
//! those is enabled (while neither is, no session verifies anyway).

use std::sync::Arc;

use chrono::{DateTime, TimeDelta, Utc};

use crate::config::{AuthConfig, PasswordProtocol};
use crate::entities::{
    Lockout, NewPassword, NewUser, OpaqueEnrollment, Principal, User, UserPatch,
};
use crate::error::{AuthError, AuthResult};
use crate::ports::{
    Clock, OpaqueRepository, PasswordHasher, Ports, SessionRepository, TokenIssuer, UserRepository,
};
use crate::services::inputs::{Enrollment, Invitee, NewAccount, UserChanges};
use crate::services::stepup::StepUp;
use crate::values::{AuthMethod, Page, Role, SessionToken, UserId};

pub struct AdminService {
    users: Arc<dyn UserRepository>,
    clock: Arc<dyn Clock>,
    /// Whether password sign-in is enabled (its lockout can be unlocked).
    password: bool,
    /// The password protocol (`classic` while password sign-in is off).
    protocol: PasswordProtocol,
    /// Present only while password sign-in is enabled with the classic protocol.
    hasher: Option<Arc<dyn PasswordHasher>>,
    /// OPAQUE storage, while the password protocol includes OPAQUE: enrollments.
    records: Option<Arc<dyn OpaqueRepository>>,
    /// Issues enrollment tokens.
    tokens: Arc<dyn TokenIssuer>,
    /// How long an enrollment stays usable (`AUTH_OPAQUE_ENROLL_HOURS`).
    lifetime: TimeDelta,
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
            protocol,
            hasher: (password && protocol.classic()).then_some(ports.hasher),
            records: if password && protocol.opaque() {
                ports.opaque_records
            } else {
                None
            },
            tokens: ports.tokens,
            lifetime: config.opaque_enrollment(),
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
    /// password sign-in is off, and `ProtocolDisabled` while it runs OPAQUE only (use
    /// [`AdminService::invite`]).
    pub async fn create(&self, actor: &Principal, account: NewAccount) -> AuthResult<User> {
        administrator(actor)?;
        self.step.check(actor).await?;
        let hasher = self.hasher()?;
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
    /// password sign-in is off fails validation on `password`, and while it runs OPAQUE only
    /// with `ProtocolDisabled` (use [`AdminService::enroll`]), before anything changes. Under
    /// `both`, a reset also deletes the account's OPAQUE record in the same transaction.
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
                let hasher = self.hasher().map_err(|error| match error {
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

    /// Stores the new password hash (which deletes any OPAQUE record and enrollment of the
    /// account in the same transaction) and unlocks the account.
    async fn reset_password(
        &self,
        actor: &Principal,
        user: &mut User,
        hash: String,
        at: DateTime<Utc>,
    ) -> AuthResult<()> {
        self.users.set_password(user.id, hash, at).await?;
        self.users.unlock(user.id).await?;
        if !user.lockout.is_clear() {
            tracing::info!(user_id = %user.id, by = %actor.user_id, "rsauth.login.unlocked");
        }
        user.lockout = Lockout::default();
        tracing::info!(user_id = %user.id, by = %actor.user_id, "rsauth.admin.password-reset");
        Ok(())
    }

    /// Creates an account without a credential under OPAQUE (ADR-011), with any role, and
    /// returns its [`Enrollment`]: a single-use token, valid for `AUTH_OPAQUE_ENROLL_HOURS`,
    /// with which the person registers their OPAQUE password
    /// ([`crate::OpaqueService::enroll_start`]). Hand the token to the person, never to logs.
    /// `MethodDisabled` while password sign-in is off, and `ProtocolDisabled` while the protocol
    /// is `classic`.
    pub async fn invite(&self, actor: &Principal, invitee: Invitee) -> AuthResult<Enrollment> {
        administrator(actor)?;
        self.step.check(actor).await?;
        let records = self.records()?;
        let now = self.clock.now();
        let id = UserId::generate();
        let (token, offer) = self.offer(id, now);
        let user = records
            .invite(
                NewUser {
                    id,
                    username: invitee.username,
                    display_name: invitee.display_name,
                    role: invitee.role,
                    created_at: now,
                },
                &offer,
            )
            .await?;
        tracing::info!(
            actor_id = %actor.user_id,
            user_id = %user.id,
            role = %user.role,
            "rsauth.admin.user-invited"
        );
        Ok(Enrollment {
            user,
            token,
            expires_at: offer.expires_at,
        })
    }

    /// Resets the account's password to a fresh [`Enrollment`] under OPAQUE (ADR-011): in one
    /// transaction it deletes the account's OPAQUE record, classic password, and earlier
    /// enrollment and stores the new one; then it unlocks the account and revokes its sessions
    /// and open second-step challenges, as a password reset does. The person registers a new
    /// password with the token ([`crate::OpaqueService::enroll_start`]). `MethodDisabled` while
    /// password sign-in is off, and `ProtocolDisabled` while the protocol is `classic`.
    pub async fn enroll(&self, actor: &Principal, id: UserId) -> AuthResult<Enrollment> {
        administrator(actor)?;
        self.step.check(actor).await?;
        let records = self.records()?;
        let mut user = self.fetch(id).await?;
        let now = self.clock.now();
        let (token, offer) = self.offer(id, now);
        records.reset(&offer).await?;
        self.users.unlock(id).await?;
        if !user.lockout.is_clear() {
            tracing::info!(user_id = %id, by = %actor.user_id, "rsauth.login.unlocked");
        }
        user.lockout = Lockout::default();
        let revoked = match &self.sessions {
            Some(sessions) => sessions.delete_all(id, None).await?,
            None => 0,
        };
        self.step.revoke(id).await?;
        tracing::info!(
            user_id = %id,
            by = %actor.user_id,
            revoked,
            protocol = "opaque",
            "rsauth.admin.password-reset"
        );
        Ok(Enrollment {
            user,
            token,
            expires_at: offer.expires_at,
        })
    }

    /// A new enrollment of `user` and its token.
    fn offer(&self, user: UserId, now: DateTime<Utc>) -> (SessionToken, OpaqueEnrollment) {
        let (token, token_hash) = self.tokens.issue();
        let offer = OpaqueEnrollment {
            user_id: user,
            token_hash,
            created_at: now,
            expires_at: now + self.lifetime,
        };
        (token, offer)
    }

    /// The OPAQUE storage: `MethodDisabled` while password sign-in is off, and
    /// `ProtocolDisabled` while the protocol is `classic`.
    fn records(&self) -> AuthResult<&Arc<dyn OpaqueRepository>> {
        match &self.records {
            Some(records) => Ok(records),
            None if self.password => Err(AuthError::ProtocolDisabled {
                protocol: self.protocol.as_str(),
            }),
            None => Err(AuthError::MethodDisabled {
                method: AuthMethod::Password.as_str(),
            }),
        }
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

    /// The password hasher: `MethodDisabled` while password sign-in is off, and
    /// `ProtocolDisabled` while it runs OPAQUE only (the server never sees a password then).
    fn hasher(&self) -> AuthResult<&Arc<dyn PasswordHasher>> {
        match &self.hasher {
            Some(hasher) => Ok(hasher),
            None if self.password => Err(AuthError::ProtocolDisabled {
                protocol: self.protocol.as_str(),
            }),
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
