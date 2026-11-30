//! `AuthService`: what every sign-in method shares. It holds the services of the enabled methods
//! ([`PasswordService`], [`MicrosoftService`]) and nothing of the others, sends each bearer token
//! to the one method that issues tokens of its shape, and serves what does not depend on the
//! method: setup status, the caller's account, approval of pending accounts, and account reads
//! for background work.

use std::sync::Arc;

use crate::config::AuthConfig;
use crate::entities::{Principal, Session, User, UserPatch};
use crate::error::{AuthError, AuthResult};
use crate::ports::{Clock, Ports, UserRepository};
use crate::services::inputs::{Registration, SetupStatus, SignedIn};
use crate::services::microsoft::MicrosoftService;
use crate::services::password::PasswordService;
use crate::services::setup::Setup;
use crate::values::{AuthMethod, ClientInfo, DisplayName, Password, SessionId, UserId};

pub struct AuthService {
    users: Arc<dyn UserRepository>,
    clock: Arc<dyn Clock>,
    config: AuthConfig,
    password: Option<Arc<PasswordService>>,
    microsoft: Option<Arc<MicrosoftService>>,
}

impl AuthService {
    /// Starts the services of the enabled sign-in methods ([`AuthConfig::methods`]) and only
    /// those: password sign-in computes its dummy hash here, and Microsoft sign-in needs
    /// [`Ports::microsoft`] and [`Ports::identities`]. The setup token is hashed (or generated
    /// and logged once while no active administrator exists; see `rustauth.setup.token-issued`).
    pub async fn new(ports: Ports, config: AuthConfig) -> AuthResult<Self> {
        let setup = Arc::new(Setup::new(&ports, &config).await?);
        let microsoft = match config.microsoft() {
            Some(settings) => Some(Arc::new(MicrosoftService::new(
                &ports,
                settings,
                setup.clone(),
            )?)),
            None => None,
        };
        let password = if config.enabled(AuthMethod::Password) {
            let service = PasswordService::new(ports.clone(), config.clone(), setup).await?;
            Some(Arc::new(service))
        } else {
            None
        };
        Ok(Self {
            users: ports.users,
            clock: ports.clock,
            config,
            password,
            microsoft,
        })
    }

    pub fn config(&self) -> &AuthConfig {
        &self.config
    }

    /// Password sign-in and its sessions, while `password` is enabled.
    pub fn password(&self) -> Option<&Arc<PasswordService>> {
        self.password.as_ref()
    }

    /// Microsoft sign-in, while `microsoft` is enabled.
    pub fn microsoft(&self) -> Option<&Arc<MicrosoftService>> {
        self.microsoft.as_ref()
    }

    /// Whether first-run setup is still open (no active administrator exists), whether
    /// password sign-ups are open, and which sign-in methods are enabled.
    pub async fn setup_status(&self) -> AuthResult<SetupStatus> {
        Ok(SetupStatus {
            needs_setup: self.users.administrators().await? == 0,
            registration_open: self.password.is_some() && self.config.registration_open(),
            methods: self.config.methods().to_vec(),
        })
    }

    /// Checks a bearer token and returns the caller, who may use the application: a pending
    /// account fails with `AccountPending`. Use it where a request is authenticated outside the
    /// guard (a WebSocket upgrade, a background job handed a token). See
    /// [`AuthService::identify`] for the rules.
    pub async fn verify(&self, bearer: &str) -> AuthResult<Principal> {
        let principal = self.identify(bearer).await?;
        if principal.pending {
            return Err(AuthError::AccountPending);
        }
        Ok(principal)
    }

    /// Checks a bearer token and returns the caller, pending accounts included
    /// (`Principal::pending` tells), for routes where the application decides what a pending
    /// account may do. A token with a `.` is a JSON Web Token, which only Microsoft sign-in
    /// accepts; any other is a session token of password sign-in. Each kind goes only to its own
    /// method, and while that method is not enabled the token is refused (`Unauthorized`)
    /// without being read.
    pub async fn identify(&self, bearer: &str) -> AuthResult<Principal> {
        if bearer.is_empty() {
            return Err(AuthError::Unauthorized);
        }
        if bearer.contains('.') {
            match &self.microsoft {
                Some(microsoft) => microsoft.verify(bearer).await,
                None => Err(AuthError::Unauthorized),
            }
        } else {
            match &self.password {
                Some(password) => password.verify(bearer).await,
                None => Err(AuthError::Unauthorized),
            }
        }
    }

    /// The caller's account.
    pub async fn me(&self, principal: &Principal) -> AuthResult<User> {
        self.users
            .get(principal.user_id)
            .await?
            .ok_or(AuthError::Unauthorized)
    }

    /// An account by id, without a signed-in caller: for background work (jobs, schedulers)
    /// that acts for a user and needs their role, disabled or pending state, or username. `None`
    /// when the account does not exist. Applications use this instead of reading `auth` tables.
    pub async fn user(&self, id: UserId) -> AuthResult<Option<User>> {
        self.users.get(id).await
    }

    /// The accounts with these ids (missing ones are left out, order not kept), for job runners
    /// that resolve many users at once.
    pub async fn users(&self, ids: &[UserId]) -> AuthResult<Vec<User>> {
        self.users.get_many(ids).await
    }

    /// Changes the caller's display name.
    pub async fn update_profile(
        &self,
        principal: &Principal,
        display_name: DisplayName,
    ) -> AuthResult<User> {
        let patch = UserPatch {
            display_name: Some(display_name),
            ..UserPatch::default()
        };
        let now = self.clock.now();
        self.users.update(principal.user_id, &patch, now).await
    }

    /// Approves a pending account, without a signed-in caller: for the application's own
    /// decision (at once, or after it collected more details from the person). An account that
    /// is not pending is returned unchanged. `NotFound` when it does not exist.
    pub async fn approve(&self, id: UserId) -> AuthResult<User> {
        let user = self
            .users
            .get(id)
            .await?
            .ok_or(AuthError::not_found("User"))?;
        if !user.is_pending() {
            return Ok(user);
        }
        let patch = UserPatch {
            approve: true,
            ..UserPatch::default()
        };
        let user = self.users.update(id, &patch, self.clock.now()).await?;
        tracing::info!(user_id = %id, "rustauth.user.approved");
        Ok(user)
    }

    /// Deletes expired sessions and the sign-in failures of usernames without an account that
    /// no longer count; returns how many rows in all (none while password sign-in is off).
    /// Applications call it periodically (hourly is plenty).
    pub async fn purge(&self) -> AuthResult<u64> {
        match &self.password {
            Some(password) => password.purge().await,
            None => Ok(0),
        }
    }

    fn password_method(&self) -> AuthResult<&PasswordService> {
        self.password.as_deref().ok_or(AuthError::MethodDisabled {
            method: AuthMethod::Password.as_str(),
        })
    }

    /// See [`PasswordService::register`].
    #[deprecated(
        since = "0.2.0",
        note = "use `AuthService::password()` (`RustAuth::password()`)"
    )]
    pub async fn register(
        &self,
        input: Registration,
        setup_token: Option<&str>,
        client: &ClientInfo,
    ) -> AuthResult<SignedIn> {
        self.password_method()?
            .register(input, setup_token, client)
            .await
    }

    /// See [`PasswordService::login`].
    #[deprecated(
        since = "0.2.0",
        note = "use `AuthService::password()` (`RustAuth::password()`)"
    )]
    pub async fn login(
        &self,
        username: &str,
        password: String,
        client: &ClientInfo,
    ) -> AuthResult<SignedIn> {
        self.password_method()?
            .login(username, password, client)
            .await
    }

    /// See [`PasswordService::logout`].
    #[deprecated(
        since = "0.2.0",
        note = "use `AuthService::password()` (`RustAuth::password()`)"
    )]
    pub async fn logout(&self, principal: &Principal) -> AuthResult<()> {
        self.password_method()?.logout(principal).await
    }

    /// See [`PasswordService::change_password`].
    #[deprecated(
        since = "0.2.0",
        note = "use `AuthService::password()` (`RustAuth::password()`)"
    )]
    pub async fn change_password(
        &self,
        principal: &Principal,
        current: String,
        new: Password,
        client: &ClientInfo,
    ) -> AuthResult<()> {
        self.password_method()?
            .change_password(principal, current, new, client)
            .await
    }

    /// See [`PasswordService::sessions`].
    #[deprecated(
        since = "0.2.0",
        note = "use `AuthService::password()` (`RustAuth::password()`)"
    )]
    pub async fn sessions(&self, principal: &Principal) -> AuthResult<Vec<Session>> {
        self.password_method()?.sessions(principal).await
    }

    /// See [`PasswordService::revoke`].
    #[deprecated(
        since = "0.2.0",
        note = "use `AuthService::password()` (`RustAuth::password()`)"
    )]
    pub async fn revoke(&self, principal: &Principal, id: SessionId) -> AuthResult<()> {
        self.password_method()?.revoke(principal, id).await
    }

    /// See [`PasswordService::revoke_others`].
    #[deprecated(
        since = "0.2.0",
        note = "use `AuthService::password()` (`RustAuth::password()`)"
    )]
    pub async fn revoke_others(&self, principal: &Principal) -> AuthResult<u64> {
        self.password_method()?.revoke_others(principal).await
    }
}

#[cfg(test)]
mod tests;
