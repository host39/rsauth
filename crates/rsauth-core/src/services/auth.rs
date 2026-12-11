//! `AuthService`: what every sign-in method shares. It holds the services of the enabled methods
//! ([`OpaqueService`] for passwords, [`MicrosoftService`], [`OidcService`], [`EmailService`],
//! [`PasskeyService`]) and nothing of the others, plus
//! the [`SessionService`] while a method that issues sessions is enabled. It sends each bearer
//! token to the one place that issues tokens of its shape, and serves what does not depend on the
//! method: setup status, the caller's account, approval of pending accounts, and account reads
//! for background work.

use std::sync::Arc;

use crate::config::{AuthConfig, Signups};
use crate::entities::{Principal, User, UserPatch};
use crate::error::{AuthError, AuthResult};
use crate::ports::{Clock, Ports, UserRepository};
use crate::services::email::{EmailService, RecoveryService};
use crate::services::guard::LoginGuard;
use crate::services::inputs::{OidcProvider, SetupStatus};
use crate::services::mfa::MfaService;
use crate::services::microsoft::MicrosoftService;
use crate::services::oidc::OidcService;
use crate::services::opaque::OpaqueService;
use crate::services::passkey::PasskeyService;
use crate::services::sessions::SessionService;
use crate::services::setup::Setup;
use crate::services::signup::SignupService;
use crate::services::stepup::StepUp;
use crate::services::vault::VaultService;
use crate::values::{AuthMethod, DisplayName, UserId};

pub struct AuthService {
    users: Arc<dyn UserRepository>,
    clock: Arc<dyn Clock>,
    config: AuthConfig,
    sessions: Option<Arc<SessionService>>,
    opaque: Option<Arc<OpaqueService>>,
    microsoft: Option<Arc<MicrosoftService>>,
    oidc: Option<Arc<OidcService>>,
    email: Option<Arc<EmailService>>,
    recovery: Option<Arc<RecoveryService>>,
    signup: Option<Arc<SignupService>>,
    vault: Option<Arc<VaultService>>,
    mfa: Option<Arc<MfaService>>,
    passkey: Option<Arc<PasskeyService>>,
}

impl AuthService {
    /// Starts the services of the enabled sign-in methods ([`AuthConfig::methods`]) and only
    /// those: password sign-in (OPAQUE) needs [`Ports::opaque_records`], [`Ports::opaque`], and
    /// `AUTH_OPAQUE_SETUP`, Microsoft sign-in needs
    /// [`Ports::microsoft`] and [`Ports::identities`], and OpenID Connect sign-in [`Ports::oidc`],
    /// [`Ports::identities`], and [`Ports::replays`], and email sign-in [`Ports::emails`],
    /// [`Ports::mailer`], and [`Ports::keyed`]. The vault (`AUTH_VAULT`) needs [`Ports::vaults`] and
    /// [`Ports::digest`], and two-factor authentication (`AUTH_MFA`) [`Ports::mfa`] and
    /// [`Ports::mfa_crypto`]. Passkey sign-in (`passkey`) needs two-factor authentication with
    /// security keys on (`AUTH_MFA_WEBAUTHN`, [`Ports::passkeys`], [`Ports::webauthn`]).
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
        let passkey = match (config.passkey(), &sessions, &mfa) {
            (Some(settings), Some(sessions), Some(mfa)) => Some(Arc::new(PasskeyService::new(
                &ports,
                &config,
                settings,
                sessions.clone(),
                mfa.clone(),
            )?)),
            _ => None,
        };
        let vault = if config.vault() {
            Some(Arc::new(VaultService::new(&ports, &config)?))
        } else {
            None
        };
        let opaque = match &sessions {
            Some(sessions) if config.enabled(AuthMethod::Password) => {
                let guard = Arc::new(LoginGuard::new(
                    ports.users.clone(),
                    ports.clock.clone(),
                    &config,
                ));
                Some(Arc::new(OpaqueService::new(
                    ports.clone(),
                    config.clone(),
                    guard,
                    setup,
                    sessions.clone(),
                    mfa.clone(),
                )?))
            }
            _ => None,
        };
        // Password recovery needs both methods: `email` mails, `password` is what it resets.
        let recovery =
            match (&email, &opaque) {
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
            opaque,
            microsoft,
            oidc,
            email,
            recovery,
            signup,
            vault,
            mfa,
            passkey,
        })
    }

    pub fn config(&self) -> &AuthConfig {
        &self.config
    }

    /// Password sign-in with OPAQUE (ADR-011: registration, sign-in, password changes, and
    /// enrollments), while `password` is enabled.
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

    /// Passkey sign-in (a discoverable passkey that verifies the user, ADR-015), while `passkey`
    /// is enabled.
    pub fn passkey(&self) -> Option<&Arc<PasskeyService>> {
        self.passkey.as_ref()
    }

    /// The sessions of password, OpenID Connect, email, and passkey sign-in (verification, the caller's list,
    /// sign-out, revocation), while either is enabled.
    pub fn session_service(&self) -> Option<&Arc<SessionService>> {
        self.sessions.as_ref()
    }

    /// Whether first-run setup is still open (no active administrator exists), whether
    /// password sign-ups are open, and which sign-in methods are enabled.
    pub async fn setup_status(&self) -> AuthResult<SetupStatus> {
        Ok(SetupStatus {
            needs_setup: self.users.administrators().await? == 0,
            registration: if self.opaque.is_some() {
                self.config.registration()
            } else {
                Signups::Off
            },
            methods: self.config.methods().to_vec(),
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
    /// count, (while password sign-in is on) expired OPAQUE states and enrollments, and (while
    /// passkey sign-in is on) expired passkey sign-in ceremonies; returns
    /// how many rows in all. Applications call it periodically (hourly is
    /// plenty).
    pub async fn purge(&self) -> AuthResult<u64> {
        let purged = match &self.sessions {
            Some(sessions) => sessions.purge().await?,
            None => 0,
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
        let ceremonies = match &self.passkey {
            Some(passkey) => passkey.purge().await?,
            None => 0,
        };
        Ok(purged + challenges + exchanges + second + states + ceremonies)
    }
}

#[cfg(test)]
mod tests;
