//! `EmailService`: the `email` sign-in method. [`EmailService::start`] creates a challenge for an
//! address and mails it as an 8-character code and a link; either one redeems the challenge
//! once, for a normal RsAuth session ([`EmailService::verify_code`],
//! [`EmailService::verify_token`]). Signed-in people confirm a new address the same way, by
//! code ([`EmailService::change`], [`EmailService::confirm`]).
//!
//! `start` answers the same for every address: it validates the input and checks the client's
//! limit, and returns a [`Delivery`] that does the work that depends on the address (reading the
//! account, storing the challenge, calling the [`Mailer`]). Run the delivery after answering
//! (the axum route spawns it), so neither the answer nor its timing tells whether the address
//! has an account. See ADR-006.
//!
//! Password recovery ([`RecoveryService`]) mails its codes and links through the same
//! challenges, limits, and delivery slots; see `recovery`.
//!
//! Built by `AuthService::new` only while `email` is enabled (`AUTH_METHODS`). While it is not,
//! nothing in this module runs: no route reaches it, no mail is sent, and the sessions it issued
//! no longer verify.

mod message;
mod recovery;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use chrono::TimeDelta;

use crate::config::{AuthConfig, EmailAccounts, EmailConfig};
use crate::entities::{
    Challenge, ChallengeKey, NewUser, Principal, Purpose, User, code, derive_username, read_code,
};
use crate::error::{AuthError, AuthResult};
use crate::ports::{
    Clock, EmailRepository, KeyedHasher, Mailer, OpaqueRepository, Ports, TokenIssuer,
    UserRepository,
};
use crate::services::email::message::{compose, notice};
use crate::services::guard::LoginGuard;
use crate::services::inputs::{SignIn, SignedIn};
use crate::services::limiter::RateLimiter;
use crate::services::mfa::MfaService;
use crate::services::sessions::SessionService;
use crate::services::setup::Setup;
use crate::services::stepup::StepUp;
use crate::values::{
    AuthMethod, ChallengeId, ClientInfo, DisplayName, Email, Role, TokenHash, UserId,
};

pub use crate::services::email::recovery::RecoveryService;

/// The window the per-address limit counts challenges in.
const WINDOW: TimeDelta = TimeDelta::hours(1);
/// Numbered username suffixes tried after the derived name, before random ones.
const NUMBERED: std::ops::RangeInclusive<u32> = 2..=5;
/// Random username suffixes tried after the numbered ones.
const RANDOM: usize = 2;
/// Longest token accepted from a client (issued tokens are 43 characters).
const MAX_TOKEN_CHARS: usize = 128;
/// Deliveries that may exist at once (started and not yet finished or dropped). Bounds the
/// detached tasks a flood of starts from many addresses can pile up behind a slow mailer.
const MAX_DELIVERIES: usize = 256;
/// The wait `RateLimited` names while every delivery slot is taken.
const BUSY_RETRY_SECS: u64 = 5;

pub struct EmailService {
    emails: Arc<dyn EmailRepository>,
    users: Arc<dyn UserRepository>,
    mailer: Arc<dyn Mailer>,
    tokens: Arc<dyn TokenIssuer>,
    /// Keys the stored hashes of codes and tokens with the server secret.
    keyed: Arc<dyn KeyedHasher>,
    clock: Arc<dyn Clock>,
    sessions: Arc<SessionService>,
    /// The first-run setup token, shared with the other sign-in methods.
    setup: Arc<Setup>,
    /// How recent the sign-in of a caller who changes their address must be.
    recent: TimeDelta,
    /// Failed redemptions per client IP (shared limit with wrong passwords, own counts).
    guard: LoginGuard,
    /// Starts per client IP.
    starts: RateLimiter,
    /// Deliveries in flight, at most [`MAX_DELIVERIES`].
    deliveries: Arc<AtomicUsize>,
    /// The second step of sign-in, while `AUTH_MFA` is on.
    mfa: Option<Arc<MfaService>>,
    /// The step-up check of address changes.
    step: StepUp,
    /// OPAQUE records, while the password protocol includes OPAQUE: an account with one has a
    /// password that recovery may replace.
    records: Option<Arc<dyn OpaqueRepository>>,
    config: EmailConfig,
}

/// What a delivery mails.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    /// A sign-in code and link.
    SignIn,
    /// A code that confirms a new address of the account.
    Change(UserId),
    /// A password recovery code and link, to the account the address is verified for.
    Recover,
}

impl EmailService {
    /// Needs [`Ports::emails`], [`Ports::mailer`], and [`Ports::keyed`].
    pub(crate) fn new(
        ports: &Ports,
        config: &AuthConfig,
        settings: &EmailConfig,
        sessions: Arc<SessionService>,
        setup: Arc<Setup>,
        mfa: Option<Arc<MfaService>>,
    ) -> AuthResult<Self> {
        let (Some(emails), Some(mailer), Some(keyed)) = (
            ports.emails.clone(),
            ports.mailer.clone(),
            ports.keyed.clone(),
        ) else {
            return Err(AuthError::internal(
                "rsauth.email.ports-missing",
                "email sign-in needs Ports::emails, Ports::mailer, and Ports::keyed",
            ));
        };
        Ok(Self {
            emails,
            users: ports.users.clone(),
            mailer,
            tokens: ports.tokens.clone(),
            keyed,
            clock: ports.clock.clone(),
            sessions,
            setup,
            recent: config.recent_sign_in(),
            guard: LoginGuard::new(ports.users.clone(), ports.clock.clone(), config),
            starts: RateLimiter::per(
                ports.clock.clone(),
                settings.ip_per_hour(),
                TimeDelta::hours(1),
            ),
            deliveries: Arc::new(AtomicUsize::new(0)),
            mfa,
            step: StepUp::new(ports, config),
            records: config
                .password_protocol()
                .opaque()
                .then(|| ports.opaque_records.clone())
                .flatten(),
            config: settings.clone(),
        })
    }

    /// The settings: link page, product name, lifetimes, and limits.
    pub fn config(&self) -> &EmailConfig {
        &self.config
    }

    /// Starts a sign-in for `email`: validates it (`Validation` on `email`) and counts the
    /// start against the client's IP (`RateLimited` over `AUTH_EMAIL_IP_PER_HOUR`), then returns
    /// the [`Delivery`] that mails the code and link. Answer the client first and run
    /// [`Delivery::send`] after (spawn it): the answer must not depend on the address. While
    /// 256 deliveries are in flight, further starts fail with `RateLimited` for every address.
    pub fn start(self: &Arc<Self>, email: &str, client: &ClientInfo) -> AuthResult<Delivery> {
        self.delivery(email, Kind::SignIn, client)
    }

    /// Validates `email`, counts the start against the client's IP, and takes a delivery slot.
    fn delivery(
        self: &Arc<Self>,
        email: &str,
        kind: Kind,
        client: &ClientInfo,
    ) -> AuthResult<Delivery> {
        let email = Email::new(email)?;
        self.starts.check(client.ip())?;
        let Some(slot) = Slot::take(&self.deliveries) else {
            tracing::warn!(ip = ?client.ip(), "rsauth.email.deliveries-full");
            return Err(AuthError::RateLimited {
                retry_after_secs: BUSY_RETRY_SECS,
            });
        };
        Ok(Delivery {
            service: self.clone(),
            email,
            kind,
            ip: client.ip(),
            _slot: slot,
        })
    }

    /// Redeems a sign-in challenge of `email` with the `code` from its mail, for a session
    /// (`methods` `{email}`). Every failure (wrong, expired, used, or superseded code, too many
    /// attempts, no challenge) is `InvalidCode` and counts against the client's IP
    /// (`RateLimited` over `AUTH_IP_FAILURE_LIMIT`). Then as [`EmailService::verify_token`].
    ///
    /// While two-factor authentication is on, an account that needs a second step fails with
    /// `MfaRequired` or `MfaEnrollmentRequired`; [`EmailService::redeem_code`] answers its
    /// challenge instead.
    pub async fn verify_code(
        &self,
        email: &str,
        code: &str,
        client: &ClientInfo,
    ) -> AuthResult<SignedIn> {
        session(self.code(email, code, client, false).await?)
    }

    /// Redeems a sign-in code as [`EmailService::verify_code`], but answers a second step as a
    /// value (see `PasswordService::sign_in`).
    pub async fn redeem_code(
        &self,
        email: &str,
        code: &str,
        client: &ClientInfo,
    ) -> AuthResult<SignIn> {
        self.code(email, code, client, true).await
    }

    async fn code(
        &self,
        email: &str,
        code: &str,
        client: &ClientInfo,
        issue: bool,
    ) -> AuthResult<SignIn> {
        let email = Email::new(email)?;
        let slot = self.guard.admit(client)?;
        let key = ChallengeKey::SignIn(email);
        let challenge = match read_code(code) {
            Some(code) => {
                let hashes = self.code_hashes(&key, &code);
                self.emails
                    .redeem(&key, &hashes, self.clock.now(), self.config.max_attempts())
                    .await?
            }
            None => None,
        };
        let Some(challenge) = challenge else {
            slot.keep();
            tracing::warn!(ip = ?client.ip(), "rsauth.email.code-rejected");
            return Err(AuthError::InvalidCode);
        };
        drop(slot);
        self.sign_in(challenge, client, issue).await
    }

    /// Redeems a sign-in challenge with the token from its link, for a session (`methods`
    /// `{email}`). An unknown, expired, used, or superseded token is `InvalidCode` and counts
    /// against the client's IP. The account with the verified address signs in (a disabled one
    /// fails with `Forbidden`); without one, `AUTH_EMAIL_NEW_ACCOUNTS` decides: `off` fails with
    /// `RegistrationClosed`, `pending` and `open` create an account (role `user`). A second step
    /// fails as for [`EmailService::verify_code`].
    pub async fn verify_token(&self, token: &str, client: &ClientInfo) -> AuthResult<SignedIn> {
        session(self.token(token, client, false).await?)
    }

    /// Redeems a link token as [`EmailService::verify_token`], but answers a second step as a
    /// value (see `PasswordService::sign_in`).
    pub async fn redeem_token(&self, token: &str, client: &ClientInfo) -> AuthResult<SignIn> {
        self.token(token, client, true).await
    }

    async fn token(&self, token: &str, client: &ClientInfo, issue: bool) -> AuthResult<SignIn> {
        let slot = self.guard.admit(client)?;
        let challenge = if valid_token(token) {
            let hashes = self.token_hashes(token);
            self.emails
                .redeem_link(
                    Purpose::SignIn,
                    &hashes,
                    self.clock.now(),
                    self.config.max_attempts(),
                )
                .await?
        } else {
            None
        };
        let Some(challenge) = challenge else {
            slot.keep();
            tracing::warn!(ip = ?client.ip(), "rsauth.email.token-rejected");
            return Err(AuthError::InvalidCode);
        };
        drop(slot);
        self.sign_in(challenge, client, issue).await
    }

    /// Starts confirming `email` as the caller's address: as [`EmailService::start`], but the
    /// mail holds a code only, which [`EmailService::confirm`] redeems for this account.
    ///
    /// Since anyone who confirms an address can then sign in with it, this needs a caller who
    /// signed in recently: their session was created within `AUTH_RECENT_SIGNIN_MINUTES`
    /// (`ReauthRequired` otherwise, also for a caller without a session, as with Microsoft
    /// sign-in). A pending account fails with `AccountPending`. The mail is bounded as for
    /// sign-in (per client IP and per mailbox), and also per account: at most
    /// `AUTH_EMAIL_PER_HOUR` change challenges per hour, so a signed-in caller cannot mail
    /// arbitrary addresses, also while new accounts are `off`. While the account has a second
    /// factor, the caller needs a recent `aal2` session (`StepUpRequired`).
    pub async fn change(
        self: &Arc<Self>,
        principal: &Principal,
        email: &str,
        client: &ClientInfo,
    ) -> AuthResult<Delivery> {
        if principal.pending {
            return Err(AuthError::AccountPending);
        }
        if !principal.signed_in_within(self.recent, self.clock.now()) {
            tracing::info!(user_id = %principal.user_id, "rsauth.email.reauth-required");
            return Err(AuthError::ReauthRequired);
        }
        self.step.check(principal).await?;
        self.delivery(email, Kind::Change(principal.user_id), client)
    }

    /// Confirms the caller's new address with the `code` from its mail: the address becomes
    /// the account's verified email. `InvalidCode` as for sign-in; `EmailTaken` when another
    /// account verified the address meanwhile. The previous verified address, if any, gets a
    /// notice of the change ([`Purpose::Changed`]); a failure to send it is logged only.
    pub async fn confirm(
        &self,
        principal: &Principal,
        code: &str,
        client: &ClientInfo,
    ) -> AuthResult<User> {
        let slot = self.guard.admit(client)?;
        let key = ChallengeKey::Change(principal.user_id);
        let now = self.clock.now();
        let challenge = match read_code(code) {
            Some(code) => {
                let hashes = self.code_hashes(&key, &code);
                self.emails
                    .redeem(&key, &hashes, now, self.config.max_attempts())
                    .await?
            }
            None => None,
        };
        let Some(challenge) = challenge else {
            slot.keep();
            tracing::warn!(user_id = %principal.user_id, ip = ?client.ip(), "rsauth.email.code-rejected");
            return Err(AuthError::InvalidCode);
        };
        drop(slot);
        let previous = self
            .users
            .get(principal.user_id)
            .await?
            .and_then(|user| user.verified_email().cloned())
            .filter(|previous| *previous != challenge.email);
        let user = self
            .emails
            .verify(principal.user_id, &challenge.email, now)
            .await?;
        tracing::info!(user_id = %user.id, email = %challenge.email, "rsauth.email.verified");
        if let Some(previous) = previous {
            self.notify(user.id, previous, &challenge.email).await;
        }
        Ok(user)
    }

    /// Tells the account's `previous` address that its address is now `new`, so a change the
    /// owner did not make (a stolen session) does not go unnoticed. Failures are logged only:
    /// the change itself stands.
    async fn notify(&self, user: UserId, previous: Email, new: &Email) {
        let mail = notice(&self.config, previous, new);
        match self.mailer.send(&mail).await {
            Ok(()) => {
                tracing::info!(user_id = %user, email = %mail.recipient(), "rsauth.email.notice-sent")
            }
            Err(error) => tracing::warn!(
                user_id = %user,
                email = %mail.recipient(),
                error = %error,
                "rsauth.email.notice-failed"
            ),
        }
    }

    /// First-run setup with email sign-in: when `setup_token` matches and no active
    /// administrator exists yet, the caller's account becomes an approved administrator. Fails
    /// with `SetupRequired` for a wrong token and `Forbidden` once an administrator exists or
    /// when the caller did not sign in by email.
    pub async fn setup(
        &self,
        principal: &Principal,
        setup_token: Option<&str>,
    ) -> AuthResult<User> {
        if principal.method != AuthMethod::Email {
            return Err(AuthError::forbidden(
                "Setup on this route needs an email sign-in.",
            ));
        }
        if !self.setup.accepts(setup_token) {
            return Err(AuthError::SetupRequired);
        }
        let user = self
            .emails
            .promote(principal.user_id, self.clock.now())
            .await?;
        tracing::info!(user_id = %user.id, "rsauth.setup.claimed");
        Ok(user)
    }

    /// Deletes challenges that expired more than an hour ago (the per-address limit no longer
    /// counts them); returns how many.
    pub async fn purge(&self) -> AuthResult<u64> {
        self.emails.purge(self.clock.now() - WINDOW).await
    }

    /// The hash a new code is stored as: HMAC-SHA256 of the code with the challenge's key,
    /// keyed by the current secret.
    fn code_hash(&self, key: &ChallengeKey, code: &str) -> TokenHash {
        self.keyed
            .hash(self.config.secret(), &code_message(key, code))
    }

    /// The hashes a presented code is compared as: under the current secret, then the previous
    /// one during a rotation.
    fn code_hashes(&self, key: &ChallengeKey, code: &str) -> Vec<TokenHash> {
        let message = code_message(key, code);
        self.config
            .secrets()
            .map(|secret| self.keyed.hash(secret, &message))
            .collect()
    }

    /// The hash a new link token is stored as, keyed by the current secret.
    fn token_hash(&self, token: &str) -> TokenHash {
        self.keyed.hash(self.config.secret(), &token_message(token))
    }

    /// The hashes a presented link token is looked up by, under each accepted secret.
    fn token_hashes(&self, token: &str) -> Vec<TokenHash> {
        let message = token_message(token);
        self.config
            .secrets()
            .map(|secret| self.keyed.hash(secret, &message))
            .collect()
    }

    /// Whether `user` has a password: a classic credential, or an OPAQUE record while the
    /// protocol includes OPAQUE. Accounts that sign in only by email or through a provider have
    /// none, and password recovery leaves them alone.
    async fn has_password(&self, user: &User) -> AuthResult<bool> {
        let classic = self
            .users
            .find(&user.username)
            .await?
            .is_some_and(|(found, credential)| found.id == user.id && credential.is_some());
        if classic {
            return Ok(true);
        }
        let Some(records) = &self.records else {
            return Ok(false);
        };
        Ok(records
            .find(&user.username)
            .await?
            .is_some_and(|(found, record)| found.id == user.id && record.is_some()))
    }

    /// The session of a redeemed sign-in challenge, or the second step the account needs.
    async fn sign_in(
        &self,
        challenge: Challenge,
        client: &ClientInfo,
        issue: bool,
    ) -> AuthResult<SignIn> {
        let user = match self.emails.account(&challenge.email).await? {
            Some(user) => user,
            None => self.provision(&challenge.email).await?,
        };
        if user.is_disabled() {
            return Err(AuthError::forbidden("This account is disabled."));
        }
        if let Some(mfa) = &self.mfa
            && let Some(step) = mfa.screen(&user, AuthMethod::Email, issue).await?
        {
            return Ok(step);
        }
        let signed = self.sessions.start(user, AuthMethod::Email, client).await?;
        tracing::info!(user_id = %signed.user.id, ip = ?client.ip(), "rsauth.email.signed-in");
        Ok(SignIn::Session(Box::new(signed)))
    }

    /// Creates the account of a first sign-in when `AUTH_EMAIL_NEW_ACCOUNTS` allows it, trying
    /// the address's local part, then numbered and random suffixes while one is taken.
    async fn provision(&self, email: &Email) -> AuthResult<User> {
        let pending = match self.config.new_accounts() {
            EmailAccounts::Pending => true,
            EmailAccounts::Open => false,
            _ => return Err(AuthError::RegistrationClosed),
        };
        let now = self.clock.now();
        let numbered = NUMBERED.map(|number| Some(number.to_string()));
        let random = (0..RANDOM).map(|_| Some(random_suffix()));
        for suffix in std::iter::once(None).chain(numbered).chain(random) {
            let username = derive_username(email.local(), suffix.as_deref());
            let display_name = DisplayName::new(email.local())
                .unwrap_or_else(|_| DisplayName::stored(username.as_str()));
            let user = NewUser {
                id: UserId::generate(),
                username,
                display_name,
                role: Role::User,
                created_at: now,
            };
            match self.emails.enroll(user, email, pending).await {
                Ok((user, created)) => {
                    if created {
                        tracing::info!(user_id = %user.id, pending, "rsauth.email.account-created");
                    }
                    return Ok(user);
                }
                Err(AuthError::UsernameTaken) => {}
                Err(error) => return Err(error),
            }
        }
        Err(AuthError::internal(
            "rsauth.email.username-unavailable",
            "every username tried for a new account was taken",
        ))
    }
}

/// The work of a start that depends on the address: storing the challenge and mailing it.
/// Returned by [`EmailService::start`] and [`EmailService::change`] after the checks that
/// decide the answer; run [`Delivery::send`] after answering.
#[must_use = "a delivery does nothing until it is sent"]
pub struct Delivery {
    service: Arc<EmailService>,
    email: Email,
    kind: Kind,
    ip: Option<std::net::IpAddr>,
    /// Held until the delivery is sent or dropped.
    _slot: Slot,
}

/// One of the [`MAX_DELIVERIES`] delivery slots, given back when dropped.
struct Slot(Arc<AtomicUsize>);

impl Slot {
    fn take(count: &Arc<AtomicUsize>) -> Option<Self> {
        // `fetch_add` then undo keeps to APIs stable on every supported toolchain.
        if count.fetch_add(1, Ordering::AcqRel) >= MAX_DELIVERIES {
            count.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        Some(Self(count.clone()))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Delivery {
    /// How long the code (and link) will work, for the answer (`expiresInSecs`).
    pub fn lifetime(&self) -> TimeDelta {
        self.service.config.ttl()
    }

    /// Stores the challenge and mails it. Mails nothing when the address has had
    /// `AUTH_EMAIL_PER_HOUR` challenges in the last hour, for a sign-in of an address without an
    /// account while new accounts are `off`, or of a disabled account; the challenge is stored
    /// all the same (except over the limit), so every address behaves alike. Failures are
    /// logged (`rsauth.email.delivery-failed`) and returned.
    pub async fn send(self) -> AuthResult<()> {
        let result = self.deliver().await;
        if let Err(error) = &result {
            tracing::warn!(error = %error, email = %self.email, "rsauth.email.delivery-failed");
        }
        result
    }

    /// What to store and whether to mail it: a change is always mailed; a sign-in only to an
    /// enabled account, or to an address without one while new accounts are allowed. A
    /// recovery is stored and mailed only for an enabled account with a password whose
    /// verified address this is; `None` (nothing stored, nothing mailed) otherwise.
    async fn plan(&self) -> AuthResult<Option<Plan>> {
        let service = &self.service;
        match self.kind {
            Kind::Change(user) => Ok(Some(Plan {
                purpose: Purpose::Change,
                key: ChallengeKey::Change(user),
                user: Some(user),
                mailed: true,
            })),
            Kind::SignIn => {
                let mailed = match service.emails.account(&self.email).await? {
                    Some(user) => !user.is_disabled(),
                    None => service.config.new_accounts() != EmailAccounts::Off,
                };
                Ok(Some(Plan {
                    purpose: Purpose::SignIn,
                    key: ChallengeKey::SignIn(self.email.clone()),
                    user: None,
                    mailed,
                }))
            }
            Kind::Recover => self.recovery().await,
        }
    }

    /// The plan of a recovery: only for an enabled account with a password whose verified
    /// address this is.
    async fn recovery(&self) -> AuthResult<Option<Plan>> {
        let service = &self.service;
        let Some(user) = service.emails.account(&self.email).await? else {
            return Ok(None);
        };
        if user.is_disabled() || !service.has_password(&user).await? {
            return Ok(None);
        }
        Ok(Some(Plan {
            purpose: Purpose::Recover,
            key: ChallengeKey::Recover(user.id),
            user: Some(user.id),
            mailed: true,
        }))
    }

    async fn deliver(&self) -> AuthResult<()> {
        let Some(plan) = self.plan().await? else {
            tracing::debug!(email = %self.email, "rsauth.recovery.not-mailed");
            return Ok(());
        };
        let Some((code, token)) = self.store(&plan).await? else {
            tracing::info!(email = %self.email, ip = ?self.ip, "rsauth.email.limited");
            return Ok(());
        };
        if !plan.mailed {
            tracing::debug!(email = %self.email, "rsauth.email.not-mailed");
            return Ok(());
        }
        self.mail(&plan, &code, &token).await
    }

    /// Mails the stored challenge of `plan`.
    async fn mail(&self, plan: &Plan, code: &str, token: &str) -> AuthResult<()> {
        let config = &self.service.config;
        let link = match plan.purpose {
            Purpose::SignIn => Some(config.link(token)),
            Purpose::Recover => config.recovery_link(token),
            _ => None,
        };
        let mail = compose(config, self.email.clone(), plan.purpose, code, link);
        self.service.mailer.send(&mail).await?;
        tracing::info!(email = %self.email, purpose = %plan.purpose, ip = ?self.ip, "rsauth.email.sent");
        Ok(())
    }

    /// Stores the challenge of `plan`, with a fresh code and link token; returns both, or
    /// `None` when the address (or the account) is over its limit.
    async fn store(&self, plan: &Plan) -> AuthResult<Option<(String, String)>> {
        let service = &self.service;
        let config = &service.config;
        let now = service.clock.now();
        let (token, _) = service.tokens.issue();
        let token_hash = service.token_hash(token.expose());
        let (_, random) = service.tokens.issue();
        let code = code(&random);
        let challenge = Challenge {
            id: ChallengeId::generate(),
            email: self.email.clone(),
            purpose: plan.purpose,
            user_id: plan.user,
            code_hash: service.code_hash(&plan.key, &code),
            token_hash,
            attempts: 0,
            created_at: now,
            expires_at: now + config.ttl(),
            consumed_at: None,
        };
        let stored = service
            .emails
            .issue(&challenge, now - WINDOW, config.per_hour())
            .await?;
        Ok(stored.then(|| (code, token.expose().to_owned())))
    }
}

/// What a delivery stores and whether it mails it.
struct Plan {
    purpose: Purpose,
    key: ChallengeKey,
    /// The account of a change or a recovery; `None` for sign-in.
    user: Option<UserId>,
    mailed: bool,
}

/// The session of an outcome without a second step (`screen` without a challenge fails
/// instead of returning one).
fn session(outcome: SignIn) -> AuthResult<SignedIn> {
    outcome.session().ok_or(AuthError::MfaRequired)
}

/// What a code's keyed hash covers: a label, the challenge's key, and the code. The labels keep
/// code and token hashes apart under one secret.
fn code_message(key: &ChallengeKey, code: &str) -> String {
    format!("rsauth.email.code:{}:{code}", key.salt())
}

/// What a link token's keyed hash covers.
fn token_message(token: &str) -> String {
    format!("rsauth.email.token:{token}")
}

/// Whether `token` can be an issued token: base64url, 1 to 128 characters.
fn valid_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= MAX_TOKEN_CHARS
        && token
            .chars()
            .all(|char| char.is_ascii_alphanumeric() || char == '-' || char == '_')
}

/// Eight hex digits from the random part of a fresh UUID v7.
fn random_suffix() -> String {
    let simple = UserId::generate().as_uuid().simple().to_string();
    simple[simple.len() - 8..].to_owned()
}

#[cfg(test)]
mod tests;
