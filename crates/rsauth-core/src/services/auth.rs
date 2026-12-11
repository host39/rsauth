//! `AuthService`: what every sign-in method shares. It holds the services of the enabled methods
//! ([`PasswordService`], [`MicrosoftService`], [`OidcService`], [`EmailService`]) and nothing of the others, plus
//! the [`SessionService`] while a method that issues sessions is enabled. It sends each bearer
//! token to the one place that issues tokens of its shape, and serves what does not depend on the
//! method: setup status, the caller's account, approval of pending accounts, and account reads
//! for background work.

use std::sync::Arc;

use crate::config::{AuthConfig, Signups};
use crate::entities::{Principal, Session, User, UserPatch};
use crate::error::{AuthError, AuthResult};
use crate::ports::{Clock, Ports, UserRepository};
use crate::services::email::{EmailService, RecoveryService};
use crate::services::guard::LoginGuard;
use crate::services::inputs::{OidcProvider, Registration, SetupStatus, SignedIn};
use crate::services::mfa::MfaService;
use crate::services::microsoft::MicrosoftService;
use crate::services::oidc::OidcService;
use crate::services::opaque::OpaqueService;
use crate::services::password::PasswordService;
use crate::services::sessions::SessionService;
use crate::services::setup::Setup;
use crate::services::signup::SignupService;
use crate::services::stepup::StepUp;
use crate::services::vault::VaultService;
use crate::values::{AuthMethod, ClientInfo, DisplayName, Password, SessionId, UserId};

pub struct AuthService {
    users: Arc<dyn UserRepository>,
    clock: Arc<dyn Clock>,
    config: AuthConfig,
    sessions: Option<Arc<SessionService>>,
    password: Option<Arc<PasswordService>>,
    opaque: Option<Arc<OpaqueService>>,
    microsoft: Option<Arc<MicrosoftService>>,
    oidc: Option<Arc<OidcService>>,
    email: Option<Arc<EmailService>>,
    recovery: Option<Arc<RecoveryService>>,
    signup: Option<Arc<SignupService>>,
    vault: Option<Arc<VaultService>>,
    mfa: Option<Arc<MfaService>>,
}

impl AuthService {
    /// Starts the services of the enabled sign-in methods ([`AuthConfig::methods`]) and only
    /// those: password sign-in computes its dummy hash here, Microsoft sign-in needs
    /// [`Ports::microsoft`] and [`Ports::identities`], and OpenID Connect sign-in [`Ports::oidc`],
    /// [`Ports::identities`], and [`Ports::replays`], and email sign-in [`Ports::emails`],
    /// [`Ports::mailer`], and [`Ports::keyed`]. The vault (`AUTH_VAULT`) needs [`Ports::vaults`] and
    /// [`Ports::digest`], and two-factor authentication (`AUTH_MFA`) [`Ports::mfa`] and
    /// [`Ports::mfa_crypto`].
    /// Sessions are served while password, OpenID Connect, or email sign-in is enabled. The setup token is hashed (or generated
    /// and logged once while no active administrator exists; see `rsauth.setup.token-issued`).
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
        let sessions = config
            .sessions()
            .then(|| Arc::new(SessionService::new(&ports, config.clone())));
        let mfa = match (config.mfa(), &sessions) {
            (Some(settings), Some(sessions)) => Some(Arc::new(MfaService::new(
                &ports,
                &config,
                settings,
                sessions.clone(),
            )?)),
            _ => None,
        };
        let oidc = match (config.oidc(), &sessions) {
            (Some(settings), Some(sessions)) => Some(Arc::new(OidcService::new(
                &ports,
                settings,
                sessions.clone(),
                setup.clone(),
            )?)),
            _ => None,
        };
        let email = match (config.email(), &sessions) {
            (Some(settings), Some(sessions)) => Some(Arc::new(EmailService::new(
                &ports,
                &config,
                settings,
                sessions.clone(),
                setup.clone(),
                mfa.clone(),
            )?)),
            _ => None,
        };
        let vault = if config.vault() {
            Some(Arc::new(VaultService::new(&ports, &config)?))
        } else {
            None
        };
        let (password, opaque) = match &sessions {
            Some(sessions) if config.enabled(AuthMethod::Password) => {
                // One guard: the lockout and the per-IP failures count both protocols.
                let guard = Arc::new(LoginGuard::new(
                    ports.users.clone(),
                    ports.clock.clone(),
                    &config,
                ));
                let opaque = if config.password_protocol().opaque() {
                    Some(Arc::new(OpaqueService::new(
                        ports.clone(),
                        config.clone(),
                        guard.clone(),
                        setup.clone(),
                        sessions.clone(),
                        mfa.clone(),
                    )?))
                } else {
                    None
                };
                let service = PasswordService::new(
                    ports.clone(),
                    config.clone(),
                    guard,
                    setup,
                    sessions.clone(),
                    mfa.clone(),
                )
                .await?;
                (Some(Arc::new(service)), opaque)
            }
            _ => (None, None),
        };
        // Password recovery needs both methods: `email` mails, `password` is what it resets.
        let recovery =
            match (&email, &password) {
                (Some(email), Some(_)) if config.recovery() => Some(Arc::new(
                    RecoveryService::new(&ports, email.clone(), StepUp::new(&ports, &config))?,
                )),
                _ => None,
            };
        let signup = match config.signup() {
            Some(settings) => Some(Arc::new(SignupService::new(&ports, settings)?)),
            None => None,
        };
        Ok(Self {
            users: ports.users,
            clock: ports.clock,
            config,
            sessions,
            password,
            opaque,
            microsoft,
            oidc,
            email,
            recovery,
            signup,
            vault,
            mfa,
        })
    }

    pub fn config(&self) -> &AuthConfig {
        &self.config
    }

    /// Password sign-in and its sessions, while `password` is enabled.
    pub fn password(&self) -> Option<&Arc<PasswordService>> {
        self.password.as_ref()
    }

    /// Password sign-in with OPAQUE (ADR-011), while `password` is enabled and
    /// `AUTH_PASSWORD_PROTOCOL` is `opaque` or `both`.
    pub fn opaque(&self) -> Option<&Arc<OpaqueService>> {
        self.opaque.as_ref()
    }

    /// Microsoft sign-in, while `microsoft` is enabled.
    pub fn microsoft(&self) -> Option<&Arc<MicrosoftService>> {
        self.microsoft.as_ref()
    }

    /// OpenID Connect sign-in, while `oidc` is enabled.
    pub fn oidc(&self) -> Option<&Arc<OidcService>> {
        self.oidc.as_ref()
    }

    /// Email sign-in (a code and a link mailed to the address), while `email` is enabled.
    pub fn email(&self) -> Option<&Arc<EmailService>> {
        self.email.as_ref()
    }

    /// Password recovery by email, while `password` and `email` are enabled and
    /// `AUTH_PASSWORD_RECOVERY_URL` is set.
    pub fn recovery(&self) -> Option<&Arc<RecoveryService>> {
        self.recovery.as_ref()
    }

    /// Self-signup with administrator approval (ADR-014), while `AUTH_SIGNUP_LINK_URL` is set:
    /// a pending account's request, the approval mail, and the decision links.
    pub fn signup(&self) -> Option<&Arc<SignupService>> {
        self.signup.as_ref()
    }

    /// The end-to-end encryption vault, while it is on (`AUTH_VAULT`, ADR-007).
    pub fn vault(&self) -> Option<&Arc<VaultService>> {
        self.vault.as_ref()
    }

    /// Two-factor authentication, while it is on (`AUTH_MFA`, ADR-008) and a method that issues
    /// sessions is enabled.
    pub fn mfa(&self) -> Option<&Arc<MfaService>> {
        self.mfa.as_ref()
    }

    /// The sessions of password, OpenID Connect, and email sign-in (verification, the caller's list,
    /// sign-out, revocation), while either is enabled.
    pub fn session_service(&self) -> Option<&Arc<SessionService>> {
        self.sessions.as_ref()
    }

    /// Whether first-run setup is still open (no active administrator exists), whether
    /// password sign-ups are open, and which sign-in methods are enabled.
    pub async fn setup_status(&self) -> AuthResult<SetupStatus> {
        Ok(SetupStatus {
            needs_setup: self.users.administrators().await? == 0,
            registration: if self.password.is_some() {
                self.config.registration()
            } else {
                Signups::Off
            },
            methods: self.config.methods().to_vec(),
            password_protocol: self
                .password
                .is_some()
                .then(|| self.config.password_protocol()),
            oidc: self.config.oidc().map(|oidc| OidcProvider {
                name: oidc.name().to_owned(),
                issuer: oidc.issuer().to_owned(),
                client_id: oidc.client_id().to_owned(),
            }),
            password_recovery: self.recovery.is_some(),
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
    /// accepts; any other is a session token, which password and OpenID Connect sign-in issue.
    /// Each kind goes only to its own place, and while no method that issues it is enabled the
    /// token is refused (`Unauthorized`) without being read. A session verifies only while the
    /// method it was established with is enabled.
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
            match &self.sessions {
                Some(sessions) => sessions.verify(bearer).await,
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
        tracing::info!(user_id = %id, "rsauth.user.approved");
        Ok(user)
    }

    /// Rejects a pending account, without a signed-in caller: deletes it. `Forbidden` for an
    /// account that is not pending, `NotFound` when it does not exist. With self-signup on,
    /// `SignupService::reject` does the same and also tells the person.
    pub async fn reject(&self, id: UserId) -> AuthResult<()> {
        let user = self
            .users
            .get(id)
            .await?
            .ok_or(AuthError::not_found("User"))?;
        if !user.is_pending() {
            return Err(AuthError::forbidden(
                "This account is not waiting for approval.",
            ));
        }
        if !self.users.delete(id).await? {
            return Err(AuthError::not_found("User"));
        }
        tracing::info!(user_id = %id, "rsauth.user.rejected");
        Ok(())
    }

    /// Deletes expired sessions, the sign-in failures of usernames without an account that no
    /// longer count, expired email challenges, the records of exchanged OpenID Connect ID tokens
    /// that no longer count, and (while `AUTH_MFA` is on) expired second-step challenges, stale
    /// unconfirmed authenticators, and second-step failures that never locked and no longer
    /// count, and (while the password protocol includes OPAQUE) expired OPAQUE states; returns
    /// how many rows in all. Applications call it periodically (hourly is
    /// plenty).
    pub async fn purge(&self) -> AuthResult<u64> {
        let purged = match (&self.password, &self.sessions) {
            (Some(password), _) => password.purge().await?,
            (None, Some(sessions)) => sessions.purge().await?,
            (None, None) => 0,
        };
        let challenges = match &self.email {
            Some(email) => email.purge().await?,
            None => 0,
        };
        let exchanges = match &self.oidc {
            Some(oidc) => oidc.purge().await?,
            None => 0,
        };
        let second = match &self.mfa {
            Some(mfa) => mfa.purge().await?,
            None => 0,
        };
        let states = match &self.opaque {
            Some(opaque) => opaque.purge().await?,
            None => 0,
        };
        Ok(purged + challenges + exchanges + second + states)
    }

    fn password_method(&self) -> AuthResult<&PasswordService> {
        self.password.as_deref().ok_or(AuthError::MethodDisabled {
            method: AuthMethod::Password.as_str(),
        })
    }

    /// See [`PasswordService::register`].
    #[deprecated(note = "use `AuthService::password()` (`RsAuth::password()`)")]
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
    #[deprecated(note = "use `AuthService::password()` (`RsAuth::password()`)")]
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
    #[deprecated(note = "use `AuthService::password()` (`RsAuth::password()`)")]
    pub async fn logout(&self, principal: &Principal) -> AuthResult<()> {
        self.password_method()?.logout(principal).await
    }

    /// See [`PasswordService::change_password`].
    #[deprecated(note = "use `AuthService::password()` (`RsAuth::password()`)")]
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
    #[deprecated(note = "use `AuthService::password()` (`RsAuth::password()`)")]
    pub async fn sessions(&self, principal: &Principal) -> AuthResult<Vec<Session>> {
        self.password_method()?.sessions(principal).await
    }

    /// See [`PasswordService::revoke`].
    #[deprecated(note = "use `AuthService::password()` (`RsAuth::password()`)")]
    pub async fn revoke(&self, principal: &Principal, id: SessionId) -> AuthResult<()> {
        self.password_method()?.revoke(principal, id).await
    }

    /// See [`PasswordService::revoke_others`].
    #[deprecated(note = "use `AuthService::password()` (`RsAuth::password()`)")]
    pub async fn revoke_others(&self, principal: &Principal) -> AuthResult<u64> {
        self.password_method()?.revoke_others(principal).await
    }
}

#[cfg(test)]
mod tests;
