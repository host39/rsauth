//! `OpaqueService`: password sign-in with OPAQUE (RFC 9807, ADR-011), so the server never sees
//! the password: not at registration, sign-in, or a password change. Every operation is two
//! round trips: a `*_start` call answers the client's first protocol message and keeps the
//! server's state under a random token, and the matching `*_finish` call takes that state
//! (once, within a minute) with the client's last message.
//!
//! Built by `AuthService::new` only while `password` is enabled and `AUTH_PASSWORD_PROTOCOL`
//! is `opaque` or `both`. Sign-ins share the classic protocol's brute-force protection
//! ([`LoginGuard`]) and its sessions (method `password`), and answer the same [`SignIn`]
//! outcome, so a second factor still follows.
//!
//! The starts of registration ([`OpaqueService::register_start`]) and of an enrollment
//! ([`OpaqueService::enroll_start`]) have no rate limit of their own here: each stores a state
//! (deleted by `AuthService::purge` once it expires), so applications that call them without
//! the axum router (whose public routes are rate limited per client IP) must limit them
//! themselves, for example with [`crate::RateLimiter`].

use std::sync::Arc;

use chrono::{DateTime, TimeDelta, Utc};

use crate::config::{AuthConfig, OpaqueSetup};
use crate::entities::{
    NewRecord, NewUser, OpaquePurpose, OpaqueRecord, OpaqueState, Principal, RegisterPolicy,
    Subject, User,
};
use crate::error::{AuthError, AuthResult};
use crate::ports::{OpaqueRepository, OpaqueServer, Ports};
use crate::services::guard::LoginGuard;
use crate::services::inputs::{OpaqueChange, OpaqueStep, SignIn, SignedIn};
use crate::services::mfa::MfaService;
use crate::services::sessions::SessionService;
use crate::services::setup::Setup;
use crate::services::shared::seconds_until;
use crate::services::stepup::StepUp;
use crate::values::{
    AuthMethod, ClientInfo, DisplayName, Password, Role, SessionToken, UserId, Username, base64,
};

/// How long the server keeps its half of a protocol run. The client stretches the password
/// (Argon2id) between the two round trips, which takes seconds at most.
const STATE_TTL_SECS: i64 = 60;

/// The prefix of the credential identifier of a fake record: a username without an OPAQUE
/// record gets an answer keyed by its name, the same every time, like a real record's.
const UNKNOWN: &[u8] = b"rsauth/opaque/unknown/";

pub struct OpaqueService {
    ports: Ports,
    records: Arc<dyn OpaqueRepository>,
    server: Arc<dyn OpaqueServer>,
    /// The OPAQUE server setup (`AUTH_OPAQUE_SETUP`).
    secret: OpaqueSetup,
    /// The setup's public key (base64url), which every record made here carries.
    server_key: String,
    config: AuthConfig,
    /// The brute-force protection shared with the classic protocol.
    guard: Arc<LoginGuard>,
    /// The first-run setup token, shared with the other sign-in methods.
    setup: Arc<Setup>,
    sessions: Arc<SessionService>,
    /// The second step of sign-in, while `AUTH_MFA` is on.
    mfa: Option<Arc<MfaService>>,
    /// The step-up check of password changes.
    step: StepUp,
}

impl OpaqueService {
    /// Prepares OPAQUE: needs [`Ports::opaque_records`], [`Ports::opaque`], and a setup the
    /// port can read.
    pub(crate) fn new(
        ports: Ports,
        config: AuthConfig,
        guard: Arc<LoginGuard>,
        setup: Arc<Setup>,
        sessions: Arc<SessionService>,
        mfa: Option<Arc<MfaService>>,
    ) -> AuthResult<Self> {
        let (Some(records), Some(server)) = (ports.opaque_records.clone(), ports.opaque.clone())
        else {
            return Err(AuthError::internal(
                "rsauth.opaque.ports-missing",
                "OPAQUE needs Ports::opaque_records and Ports::opaque",
            ));
        };
        let Some(secret) = config.opaque_setup().cloned() else {
            return Err(AuthError::internal(
                "rsauth.opaque.setup-missing",
                "OPAQUE needs AUTH_OPAQUE_SETUP",
            ));
        };
        let server_key = base64::encode(&server.public_key(secret.bytes())?);
        let step = StepUp::new(&ports, &config);
        Ok(Self {
            ports,
            records,
            server,
            secret,
            server_key,
            config,
            guard,
            setup,
            sessions,
            mfa,
            step,
        })
    }

    /// The server's public key (base64url): clients may pin it, since the protocol returns the
    /// key the record was made with.
    pub fn server_key(&self) -> &str {
        &self.server_key
    }

    /// The protocol version and cipher suite of new records.
    pub fn suite(&self) -> &'static str {
        self.server.suite()
    }

    /// Starts a sign-in with the client's credential request. Every username gets an answer of
    /// the same shape and cost: one without an account or an OPAQUE record gets a fake record
    /// no password opens. The attempt counts as a failure of the account (or username) and the
    /// client IP from here on, because the client can test its password guess against the
    /// answer alone; [`OpaqueService::login_finish`] gives it back when it proves the password.
    /// The reservation that fills the failure window locks the account at once, and its own
    /// correct finish lifts that lock. A locked account fails with `AccountLocked` here.
    pub async fn login_start(
        &self,
        username: &str,
        request: &[u8],
        client: &ClientInfo,
    ) -> AuthResult<OpaqueStep> {
        let slot = self.guard.admit(client)?;
        let Ok(username) = Username::new(username) else {
            // No account can have an invalid username: not tracked by name.
            slot.keep();
            return Err(AuthError::InvalidCredentials);
        };
        let found = self.records.find(&username).await?;
        let subject = match &found {
            Some((user, _)) => Subject::User(user.id),
            None => Subject::Name(username.clone()),
        };
        let seen = match self.guard.begin(&subject).await {
            Err(AuthError::NotFound { .. }) => {
                slot.keep();
                return Err(AuthError::InvalidCredentials);
            }
            other => other?,
        };
        let counted = slot.defer();
        let locked_until = self.guard.hold(&subject, seen).await?;
        let user_id = found.as_ref().map(|(user, _)| user.id);
        let record = found
            .as_ref()
            .and_then(|(_, record)| record.as_ref())
            .filter(|record| self.usable(record));
        let identifier = match record {
            Some(record) => record.identifier.clone(),
            None => unknown(&username),
        };
        let Some((state, response)) = self.server.start(
            self.secret.bytes(),
            record.map(|record| record.record.as_slice()),
            request,
            &identifier,
        )?
        else {
            return Err(malformed("credentialRequest"));
        };
        let (token, mut draft) = self.draft(OpaquePurpose::Login);
        draft.user_id = user_id;
        draft.username = Some(username);
        draft.identifier = record.map(|record| record.identifier.clone());
        draft.state = Some(state);
        draft.failures = seen.failed_count;
        draft.locked_until = locked_until;
        draft.ip = counted;
        self.records.start(&draft).await?;
        Ok(OpaqueStep {
            token,
            response,
            expires_at: draft.expires_at,
            username: None,
        })
    }

    /// Finishes a sign-in with the token [`OpaqueService::login_start`] returned and the
    /// client's credential finalization. A wrong password, an unknown username, an expired or
    /// used token, and a record replaced meanwhile all fail with `InvalidCredentials` (or
    /// `AccountLocked` when this attempt locked the account); a disabled account fails with
    /// `Forbidden` only after the correct password. While `AUTH_MFA` is on, an account that
    /// needs a second step gets its challenge instead of a session, unless its record was
    /// replaced (a password change or reset) since the start: that change revoked the
    /// account's challenges, and this attempt proved the old password.
    pub async fn login_finish(
        &self,
        login: &str,
        finalization: &[u8],
        client: &ClientInfo,
    ) -> AuthResult<SignIn> {
        let now = self.ports.clock.now();
        let hash = self.ports.tokens.hash(login);
        let Some(state) = self.records.take(&hash, OpaquePurpose::Login, now).await? else {
            return Err(AuthError::InvalidCredentials);
        };
        let subject = subject(&state)?;
        let proven = state
            .state
            .as_deref()
            .is_some_and(|server| self.server.finish(server, finalization));
        let user = match (proven, state.user_id) {
            (true, Some(id)) => self.ports.users.get(id).await?,
            _ => None,
        };
        let Some(user) = user else {
            self.guard.failed(client, &subject, state.failures);
            return Err(refusal(&state, now, AuthError::InvalidCredentials));
        };
        match self.lift(&subject, &state).await {
            Err(AuthError::NotFound { .. }) => return Err(AuthError::InvalidCredentials),
            other => other?,
        }
        self.guard.forgive(state.ip);
        if user.is_disabled() {
            return Err(AuthError::forbidden("This account is disabled."));
        }
        if let Some(mfa) = &self.mfa {
            if !self.unchanged(&user, state.identifier.as_deref()).await? {
                tracing::info!(user_id = %user.id, "rsauth.login.superseded");
                return Err(AuthError::InvalidCredentials);
            }
            if let Some(step) = mfa.screen(&user, AuthMethod::Password, true).await? {
                return Ok(step);
            }
        }
        let signed = self
            .sessions
            .start(user, AuthMethod::Password, client)
            .await?;
        self.confirm(&signed, state.identifier.as_deref()).await?;
        tracing::info!(
            user_id = %signed.user.id,
            ip = ?client.ip(),
            protocol = "opaque",
            "rsauth.login.succeeded"
        );
        Ok(SignIn::Session(Box::new(signed)))
    }

    /// Starts the registration of a new account with the client's registration request. The
    /// record to come gets a fresh random credential identifier, so the answer reveals nothing
    /// about any other account and cannot be prepared ahead of a registration. Fails early with
    /// `RegistrationClosed` while registration is closed and setup is done; the username is
    /// checked for its form only (whether it is taken shows at the finish, as with the classic
    /// registration).
    pub async fn register_start(&self, username: &str, request: &[u8]) -> AuthResult<OpaqueStep> {
        let username = Username::new(username)?;
        if !self.config.registration_open() && self.ports.users.administrators().await? > 0 {
            return Err(AuthError::RegistrationClosed);
        }
        let identifier = self.identifier();
        let Some(response) = self
            .server
            .register(self.secret.bytes(), request, &identifier)?
        else {
            return Err(malformed("registrationRequest"));
        };
        let (token, mut draft) = self.draft(OpaquePurpose::Register);
        draft.username = Some(username);
        draft.identifier = Some(identifier);
        self.records.start(&draft).await?;
        Ok(OpaqueStep {
            token,
            response,
            expires_at: draft.expires_at,
            username: None,
        })
    }

    /// Creates the account with the client's registration record and signs it in, under the
    /// rules of the classic registration: while no active administrator exists, `setup_token`
    /// must match and the account becomes an administrator; afterwards registration must be
    /// open and creates plain users. The account has no classic password.
    pub async fn register_finish(
        &self,
        registration: &str,
        display_name: &str,
        setup_token: Option<&str>,
        upload: &[u8],
        client: &ClientInfo,
    ) -> AuthResult<SignedIn> {
        let display_name = DisplayName::new(display_name)?;
        let record = self
            .server
            .record(upload)
            .ok_or_else(|| malformed("registrationRecord"))?;
        let policy = RegisterPolicy {
            registration_open: self.config.registration_open(),
            setup_token_ok: self.setup.accepts(setup_token),
        };
        // Fail before the state is spent; the repository checks again under its lock.
        policy.decide(self.ports.users.administrators().await?)?;
        let state = self
            .take(registration, OpaquePurpose::Register, None)
            .await?
            .ok_or_else(|| expired("registration"))?;
        let (Some(username), Some(identifier)) = (state.username, state.identifier) else {
            return Err(broken());
        };
        let now = self.ports.clock.now();
        let user = self
            .records
            .sign_up(
                NewUser {
                    id: UserId::generate(),
                    username,
                    display_name,
                    role: Role::User,
                    created_at: now,
                },
                self.new_record(identifier, record),
                policy,
            )
            .await?;
        tracing::info!(
            user_id = %user.id,
            role = %user.role,
            protocol = "opaque",
            "rsauth.user.registered"
        );
        self.sessions
            .start(user, AuthMethod::Password, client)
            .await
    }

    /// Starts a password change of the caller: a sign-in with the current password (its
    /// credential request) and the registration of the new one (its registration request) in
    /// one round trip. The current password counts toward the lockout as at sign-in. While the
    /// account has a second factor, the caller needs a recent `aal2` session
    /// (`StepUpRequired`). An account without a usable OPAQUE record (a classic account, or a
    /// record of another suite or setup) fails at once with a validation error on `current`,
    /// before anything counts: the caller is signed in, so this reveals nothing.
    pub async fn change_start(
        &self,
        principal: &Principal,
        credential_request: &[u8],
        registration_request: &[u8],
        client: &ClientInfo,
    ) -> AuthResult<OpaqueChange> {
        self.step.check(principal).await?;
        let Some((user, record)) = self.caller(principal).await? else {
            return Err(AuthError::Unauthorized);
        };
        let Some(record) = record.filter(|record| self.usable(record)) else {
            return Err(AuthError::validation(
                "current",
                "This account has no OPAQUE password to change.",
            ));
        };
        let slot = self.guard.admit(client)?;
        let subject = Subject::User(user.id);
        let seen = self.guard.begin(&subject).await.map_err(stale)?;
        let counted = slot.defer();
        let locked_until = self.guard.hold(&subject, seen).await?;
        let Some((state, credential_response)) = self.server.start(
            self.secret.bytes(),
            Some(record.record.as_slice()),
            credential_request,
            &record.identifier,
        )?
        else {
            return Err(malformed("credentialRequest"));
        };
        let identifier = self.identifier();
        let Some(registration_response) =
            self.server
                .register(self.secret.bytes(), registration_request, &identifier)?
        else {
            return Err(malformed("registrationRequest"));
        };
        let (token, mut draft) = self.draft(OpaquePurpose::Change);
        draft.user_id = Some(user.id);
        draft.username = Some(user.username);
        draft.identifier = Some(identifier);
        draft.state = Some(state);
        draft.failures = seen.failed_count;
        draft.locked_until = locked_until;
        draft.ip = counted;
        self.records.start(&draft).await?;
        Ok(OpaqueChange {
            token,
            credential_response,
            registration_response,
            expires_at: draft.expires_at,
        })
    }

    /// Finishes a password change: the credential finalization must prove the current
    /// password (a wrong one fails as a validation error on `current`, so clients do not take
    /// it for an expired session), then the new record replaces the old one (and any classic
    /// password), and the caller's other sessions and open second-step challenges are revoked.
    pub async fn change_finish(
        &self,
        principal: &Principal,
        change: &str,
        finalization: &[u8],
        upload: &[u8],
        client: &ClientInfo,
    ) -> AuthResult<()> {
        self.step.check(principal).await?;
        let record = self
            .server
            .record(upload)
            .ok_or_else(|| malformed("registrationRecord"))?;
        let state = self
            .take(change, OpaquePurpose::Change, Some(principal.user_id))
            .await?
            .ok_or_else(|| expired("change"))?;
        let subject = Subject::User(principal.user_id);
        let now = self.ports.clock.now();
        let proven = state
            .state
            .as_deref()
            .is_some_and(|server| self.server.finish(server, finalization));
        if !proven {
            self.guard.failed(client, &subject, state.failures);
            return Err(refusal(
                &state,
                now,
                AuthError::validation("current", "Current password is incorrect."),
            ));
        }
        self.lift(&subject, &state).await.map_err(stale)?;
        self.guard.forgive(state.ip);
        let identifier = state.identifier.ok_or_else(broken)?;
        self.records
            .save(principal.user_id, self.new_record(identifier, record))
            .await
            .map_err(stale)?;
        let revoked = self
            .ports
            .sessions
            .delete_all(principal.user_id, principal.session_id)
            .await?;
        self.step.revoke(principal.user_id).await?;
        tracing::info!(
            user_id = %principal.user_id,
            revoked,
            protocol = "opaque",
            "rsauth.password.changed"
        );
        Ok(())
    }

    /// Starts moving the caller's classic password to OPAQUE (`both` only; ADR-011): the client
    /// sends the classic password once more, right after a classic sign-in, with the
    /// registration request of the same password. The classic password is checked as by a
    /// password change (it counts toward the lockout and fails as a validation error on
    /// `current`), so a stolen session cannot replace the password. `ProtocolDisabled` while
    /// the classic protocol is off: the server would see the password.
    pub async fn upgrade_start(
        &self,
        principal: &Principal,
        current: String,
        request: &[u8],
        client: &ClientInfo,
    ) -> AuthResult<OpaqueStep> {
        self.classic()?;
        self.step.check(principal).await?;
        let slot = self.guard.admit(client)?;
        let Some((user, credential)) = self
            .ports
            .users
            .find(&principal.username)
            .await?
            .filter(|(user, _)| user.id == principal.user_id)
        else {
            return Err(AuthError::Unauthorized);
        };
        let Some(credential) = credential else {
            return Err(AuthError::validation(
                "current",
                "This account has no classic password to move.",
            ));
        };
        let subject = Subject::User(user.id);
        let seen = self.guard.begin(&subject).await.map_err(stale)?;
        let current = Password::candidate(current);
        if !self.ports.hasher.verify(&current, &credential.hash).await? {
            slot.keep();
            return Err(match self.guard.fail(client, &subject, seen).await {
                AuthError::InvalidCredentials => {
                    AuthError::validation("current", "Current password is incorrect.")
                }
                other => other,
            });
        }
        self.guard.succeed(&subject).await.map_err(stale)?;
        drop(slot);
        let identifier = self.identifier();
        let Some(response) = self
            .server
            .register(self.secret.bytes(), request, &identifier)?
        else {
            return Err(malformed("registrationRequest"));
        };
        let (token, mut draft) = self.draft(OpaquePurpose::Upgrade);
        draft.user_id = Some(user.id);
        draft.username = Some(user.username);
        draft.identifier = Some(identifier);
        self.records.start(&draft).await?;
        Ok(OpaqueStep {
            token,
            response,
            expires_at: draft.expires_at,
            username: None,
        })
    }

    /// Finishes the move to OPAQUE: stores the record and deletes the classic password in one
    /// transaction, so the account signs in with OPAQUE only from now on (no downgrade). Like a
    /// password change, it revokes the caller's other sessions (the current one stays) and the
    /// account's open second-step challenges.
    pub async fn upgrade_finish(
        &self,
        principal: &Principal,
        registration: &str,
        upload: &[u8],
    ) -> AuthResult<()> {
        self.classic()?;
        self.step.check(principal).await?;
        let record = self
            .server
            .record(upload)
            .ok_or_else(|| malformed("registrationRecord"))?;
        let state = self
            .take(
                registration,
                OpaquePurpose::Upgrade,
                Some(principal.user_id),
            )
            .await?
            .ok_or_else(|| expired("registration"))?;
        let identifier = state.identifier.ok_or_else(broken)?;
        self.records
            .save(principal.user_id, self.new_record(identifier, record))
            .await
            .map_err(stale)?;
        let revoked = self
            .ports
            .sessions
            .delete_all(principal.user_id, principal.session_id)
            .await?;
        self.step.revoke(principal.user_id).await?;
        tracing::info!(user_id = %principal.user_id, revoked, "rsauth.password.upgraded");
        Ok(())
    }

    /// Starts an enrollment: the first OPAQUE password of an account an administrator invited
    /// or reset ([`crate::AdminService::invite`], [`crate::AdminService::enroll`]), with the
    /// enrollment token the administrator handed out and the client's registration request.
    /// The token is checked, not spent: it stays usable until a finish stores a record with
    /// it, so a client that loses the second round trip can start again. An unknown, expired,
    /// spent, or replaced token fails with a validation error on `enrollment`. The answer names
    /// the account's username.
    pub async fn enroll_start(&self, enrollment: &str, request: &[u8]) -> AuthResult<OpaqueStep> {
        let now = self.ports.clock.now();
        let hash = self.ports.tokens.hash(enrollment);
        let Some((user, offer)) = self.records.enrollment(&hash, now).await? else {
            return Err(expired_enrollment());
        };
        let identifier = self.identifier();
        let Some(response) = self
            .server
            .register(self.secret.bytes(), request, &identifier)?
        else {
            return Err(malformed("registrationRequest"));
        };
        let (token, mut draft) = self.draft(OpaquePurpose::Enroll);
        draft.user_id = Some(user.id);
        draft.username = Some(user.username.clone());
        draft.identifier = Some(identifier);
        draft.enrollment = Some(hash);
        draft.expires_at = draft.expires_at.min(offer.expires_at);
        self.records.start(&draft).await?;
        Ok(OpaqueStep {
            token,
            response,
            expires_at: draft.expires_at,
            username: Some(user.username),
        })
    }

    /// Finishes an enrollment: spends the enrollment token and stores the record in one
    /// transaction (any classic password goes with it). Fails with a validation error on
    /// `registration` for an unknown, expired, or used state, and on `enrollment` when the
    /// token was spent, expired, or replaced by a newer one meanwhile. No session: the person
    /// signs in with the new password next, so a second factor still applies.
    pub async fn enroll_finish(&self, registration: &str, upload: &[u8]) -> AuthResult<()> {
        let record = self
            .server
            .record(upload)
            .ok_or_else(|| malformed("registrationRecord"))?;
        let state = self
            .take(registration, OpaquePurpose::Enroll, None)
            .await?
            .ok_or_else(|| expired("registration"))?;
        let (Some(user), Some(identifier), Some(enrollment)) =
            (state.user_id, state.identifier, state.enrollment)
        else {
            return Err(broken());
        };
        if !self
            .records
            .enroll(user, &enrollment, self.new_record(identifier, record))
            .await?
        {
            return Err(expired_enrollment());
        }
        tracing::info!(user_id = %user, protocol = "opaque", "rsauth.password.enrolled");
        Ok(())
    }

    /// Deletes server states of protocol runs and enrollments that expired; returns how many.
    pub async fn purge(&self) -> AuthResult<u64> {
        self.records.purge(self.ports.clock.now()).await
    }

    /// Whether `record` was made by this server's suite and setup. Any other is treated as
    /// missing (logged), so the sign-in gets a fake answer and fails.
    fn usable(&self, record: &OpaqueRecord) -> bool {
        if record.suite != self.server.suite() {
            tracing::warn!(user_id = %record.user_id, suite = %record.suite, "rsauth.opaque.suite-unknown");
            return false;
        }
        if record.server_key != self.server_key {
            tracing::warn!(user_id = %record.user_id, "rsauth.opaque.setup-changed");
            return false;
        }
        true
    }

    /// The caller's account and OPAQUE record; `None` when the session is stale.
    async fn caller(
        &self,
        principal: &Principal,
    ) -> AuthResult<Option<(User, Option<OpaqueRecord>)>> {
        Ok(self
            .records
            .find(&principal.username)
            .await?
            .filter(|(user, _)| user.id == principal.user_id))
    }

    /// Takes the state under `token` for `purpose`, when it belongs to `user` (if given).
    async fn take(
        &self,
        token: &str,
        purpose: OpaquePurpose,
        user: Option<UserId>,
    ) -> AuthResult<Option<OpaqueState>> {
        let hash = self.ports.tokens.hash(token);
        let state = self
            .records
            .take(&hash, purpose, self.ports.clock.now())
            .await?;
        Ok(state.filter(|state| user.is_none() || state.user_id == user))
    }

    /// Clears the failures after a proven password: lifts the lock this attempt's reservation
    /// set, or clears the count unless a concurrent attempt locked the account (that lock
    /// wins).
    async fn lift(&self, subject: &Subject, state: &OpaqueState) -> AuthResult<()> {
        match (subject, state.locked_until) {
            (Subject::User(id), Some(_)) => self.ports.users.unlock(*id).await,
            _ => self.guard.succeed(subject).await,
        }
    }

    /// Withdraws a new session whose record was replaced while the sign-in ran (a password
    /// change or reset revoked the account's sessions before this one existed).
    async fn confirm(&self, signed: &SignedIn, identifier: Option<&[u8]>) -> AuthResult<()> {
        if self.unchanged(&signed.user, identifier).await? {
            return Ok(());
        }
        self.sessions.withdraw(signed).await?;
        tracing::info!(
            user_id = %signed.user.id,
            session_id = %signed.session.id,
            "rsauth.login.superseded"
        );
        Err(AuthError::InvalidCredentials)
    }

    /// Whether `user` still has the record whose credential `identifier` the sign-in proved.
    async fn unchanged(&self, user: &User, identifier: Option<&[u8]>) -> AuthResult<bool> {
        let current = self.records.find(&user.username).await?;
        Ok(current.is_some_and(|(found, record)| {
            found.id == user.id
                && record.as_ref().map(|record| record.identifier.as_slice()) == identifier
        }))
    }

    /// A new state for `purpose` with its token, expiring in a minute.
    fn draft(&self, purpose: OpaquePurpose) -> (SessionToken, OpaqueState) {
        let now = self.ports.clock.now();
        let (token, token_hash) = self.ports.tokens.issue();
        let state = OpaqueState {
            token_hash,
            purpose,
            user_id: None,
            username: None,
            identifier: None,
            state: None,
            failures: 0,
            locked_until: None,
            enrollment: None,
            ip: None,
            created_at: now,
            expires_at: now + TimeDelta::seconds(STATE_TTL_SECS),
        };
        (token, state)
    }

    /// A fresh random credential identifier for a new record (256 bits).
    fn identifier(&self) -> Vec<u8> {
        let (token, _) = self.ports.tokens.issue();
        token.expose().as_bytes().to_vec()
    }

    fn new_record(&self, identifier: Vec<u8>, record: Vec<u8>) -> NewRecord {
        NewRecord {
            suite: self.server.suite().to_owned(),
            server_key: self.server_key.clone(),
            identifier,
            record,
            at: self.ports.clock.now(),
        }
    }

    fn classic(&self) -> AuthResult<()> {
        if self.config.password_protocol().classic() {
            Ok(())
        } else {
            Err(AuthError::ProtocolDisabled {
                protocol: self.config.password_protocol().as_str(),
            })
        }
    }
}

/// The credential identifier of a fake record for `username`.
fn unknown(username: &Username) -> Vec<u8> {
    [UNKNOWN, username.canonical().as_bytes()].concat()
}

/// The account or username a sign-in state counts against.
fn subject(state: &OpaqueState) -> AuthResult<Subject> {
    match (state.user_id, &state.username) {
        (Some(id), _) => Ok(Subject::User(id)),
        (None, Some(name)) => Ok(Subject::Name(name.clone())),
        (None, None) => Err(broken()),
    }
}

/// The answer to an unproven attempt: `AccountLocked` while the lock its reservation set
/// holds, `error` otherwise.
fn refusal(state: &OpaqueState, now: DateTime<Utc>, error: AuthError) -> AuthError {
    match state.locked_until {
        Some(until) if until > now => AuthError::AccountLocked {
            retry_after_secs: seconds_until(now, until),
        },
        _ => error,
    }
}

/// A missing account means the caller's session is stale.
fn stale(error: AuthError) -> AuthError {
    match error {
        AuthError::NotFound { .. } => AuthError::Unauthorized,
        other => other,
    }
}

fn malformed(field: &str) -> AuthError {
    AuthError::validation(field, "The OPAQUE message is malformed.")
}

fn expired(field: &str) -> AuthError {
    AuthError::validation(field, "This step expired or was already used. Start again.")
}

fn expired_enrollment() -> AuthError {
    AuthError::validation(
        "enrollment",
        "This enrollment expired or was already used. Ask an administrator for a new one.",
    )
}

fn broken() -> AuthError {
    AuthError::internal(
        "rsauth.opaque.state-incomplete",
        "an OPAQUE state misses a field its purpose needs",
    )
}

#[cfg(test)]
mod tests;
