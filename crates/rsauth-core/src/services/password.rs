//! `PasswordService`: the `password` sign-in method. Registration, sign-in with a username and
//! password, and password changes, with the brute-force protection of [`LoginGuard`]. The
//! sessions it issues belong to the shared [`SessionService`]; its session operations here
//! delegate to it.
//!
//! Built by `AuthService::new` only while `password` is enabled (`AUTH_METHODS`). While it is
//! not, nothing in this module runs: no route reaches it, no dummy hash is computed, and
//! sessions it issued no longer verify. While `AUTH_PASSWORD_PROTOCOL` is `opaque` (ADR-011),
//! the classic operations (registration, sign-in, password change) fail with
//! `ProtocolDisabled` and no dummy hash is computed; `OpaqueService` signs in instead.

use std::sync::Arc;

use crate::config::AuthConfig;
use crate::entities::{
    NewPassword, NewUser, PasswordCredential, Principal, RegisterPolicy, Session, Subject, User,
};
use crate::error::{AuthError, AuthResult};
use crate::ports::{OpaqueRepository, Ports};
use crate::services::guard::{LoginGuard, Slot};
use crate::services::inputs::{Registration, SignIn, SignedIn};
use crate::services::mfa::MfaService;
use crate::services::sessions::SessionService;
use crate::services::setup::Setup;
use crate::services::shared::ip_key;
use crate::services::stepup::StepUp;
use crate::values::{AuthMethod, ClientInfo, Password, Role, SessionId, UserId, Username};

pub struct PasswordService {
    ports: Ports,
    config: AuthConfig,
    /// The brute-force protection, shared with OPAQUE sign-in.
    guard: Arc<LoginGuard>,
    /// The first-run setup token, shared with the other sign-in methods.
    setup: Arc<Setup>,
    /// The sessions it issues, shared with the other methods that issue sessions.
    sessions: Arc<SessionService>,
    /// The second step of sign-in, while `AUTH_MFA` is on.
    mfa: Option<Arc<MfaService>>,
    /// The step-up check of password changes.
    step: StepUp,
    /// A real hash of a random password: unknown usernames are verified against it so they cost
    /// the same hashing time as real accounts. `None` while the classic protocol is off.
    dummy: Option<String>,
    /// OPAQUE states, while both protocols run: a classic sign-in that succeeds releases the
    /// OPAQUE attempts of the account from the same client IP that it follows.
    records: Option<Arc<dyn OpaqueRepository>>,
}

impl PasswordService {
    /// Prepares password sign-in: computes the dummy hash while the classic protocol runs.
    pub(crate) async fn new(
        ports: Ports,
        config: AuthConfig,
        guard: Arc<LoginGuard>,
        setup: Arc<Setup>,
        sessions: Arc<SessionService>,
        mfa: Option<Arc<MfaService>>,
    ) -> AuthResult<Self> {
        let dummy = if config.password_protocol().classic() {
            let (filler, _) = ports.tokens.issue();
            let password = Password::candidate(filler.expose().to_owned());
            Some(ports.hasher.hash(&password).await?)
        } else {
            None
        };
        let step = StepUp::new(&ports, &config);
        let protocol = config.password_protocol();
        let records = if protocol.classic() && protocol.opaque() {
            ports.opaque_records.clone()
        } else {
            None
        };
        Ok(Self {
            ports,
            config,
            guard,
            setup,
            sessions,
            mfa,
            step,
            dummy,
            records,
        })
    }

    /// Creates an account and signs it in. While no active administrator exists (first-run
    /// setup), `setup_token` must match and the account becomes an administrator; afterwards
    /// registration must be open and creates plain users. The repository makes the final
    /// decision inside its lock.
    pub async fn register(
        &self,
        input: Registration,
        setup_token: Option<&str>,
        client: &ClientInfo,
    ) -> AuthResult<SignedIn> {
        self.classic()?;
        let policy = RegisterPolicy {
            registration_open: self.config.registration_open(),
            setup_token_ok: self.setup.accepts(setup_token),
        };
        // Fail early, before spending hashing work; the repository checks again under its lock.
        policy.decide(self.ports.users.administrators().await?)?;
        let now = self.ports.clock.now();
        let hash = self.ports.hasher.hash(&input.password).await?;
        let user = self
            .ports
            .users
            .register(
                NewUser {
                    id: UserId::generate(),
                    username: input.username,
                    display_name: input.display_name,
                    role: Role::User,
                    created_at: now,
                },
                NewPassword {
                    hash,
                    changed_at: now,
                },
                policy,
            )
            .await?;
        tracing::info!(user_id = %user.id, role = %user.role, "rsauth.user.registered");
        self.start(user, client).await
    }

    /// Signs in with a username and password. Unknown usernames verify against the dummy hash
    /// and fail with the same error, and locked accounts (or unknown usernames) are refused
    /// before the password is checked. A disabled account fails with `Forbidden` only after the
    /// correct password. A password changed or reset while the check ran fails it with
    /// `InvalidCredentials`.
    ///
    /// While two-factor authentication is on (`AUTH_MFA`), an account that needs a second step
    /// fails with `MfaRequired` or `MfaEnrollmentRequired` after the correct password, without
    /// a session; use [`PasswordService::sign_in`] to get its challenge instead.
    pub async fn login(
        &self,
        username: &str,
        password: String,
        client: &ClientInfo,
    ) -> AuthResult<SignedIn> {
        match self.authenticate(username, password, client, false).await? {
            SignIn::Session(signed) => Ok(*signed),
            // `authenticate` without a challenge fails instead of returning a second step.
            _ => Err(AuthError::MfaRequired),
        }
    }

    /// Signs in as [`PasswordService::login`], but answers a second step as a value: a session,
    /// or (while `AUTH_MFA` is on) a challenge to finish with `MfaService::verify`, or one to
    /// enroll an authenticator with when the account's role requires one.
    pub async fn sign_in(
        &self,
        username: &str,
        password: String,
        client: &ClientInfo,
    ) -> AuthResult<SignIn> {
        self.authenticate(username, password, client, true).await
    }

    async fn authenticate(
        &self,
        username: &str,
        password: String,
        client: &ClientInfo,
        issue: bool,
    ) -> AuthResult<SignIn> {
        self.classic()?;
        let slot = self.guard.admit(client)?;
        let password = Password::candidate(password);
        let Ok(username) = Username::new(username) else {
            // No account can have an invalid username, so it is not tracked by name (where it
            // could only collide with a valid one).
            return Err(self.reject(&password, slot).await);
        };
        let found = self.ports.users.find(&username).await?;
        let subject = match &found {
            Some((user, _)) => Subject::User(user.id),
            None => Subject::Name(username),
        };
        let seen = match self.guard.begin(&subject).await {
            // Deleted since it was found: answer as for any unknown username.
            Err(AuthError::NotFound { .. }) => return Err(self.reject(&password, slot).await),
            other => other?,
        };
        let Some((user, credential)) = found else {
            self.matches(&password, None).await?;
            slot.keep();
            return Err(self.guard.fail(client, &subject, seen).await);
        };
        if !self.matches(&password, credential.as_ref()).await? {
            slot.keep();
            return Err(self.guard.fail(client, &subject, seen).await);
        }
        self.release(user.id, client).await?;
        let outcome = match self
            .complete(&subject, user, credential.as_ref(), client, issue)
            .await
        {
            // Deleted during the check: answer as for any unknown username.
            Err(AuthError::NotFound { .. }) => Err(AuthError::InvalidCredentials),
            other => other,
        }?;
        if let SignIn::Session(signed) = &outcome {
            tracing::info!(user_id = %signed.user.id, ip = ?client.ip(), "rsauth.login.succeeded");
        }
        Ok(outcome)
    }

    /// Whether a classic sign-in that succeeded should offer the move to OPAQUE (ADR-011): while
    /// both protocols run (`both`). Every credential change leaves an account with exactly one
    /// of a classic password and an OPAQUE record, so an account that just signed in with a
    /// classic password has no OPAQUE record. The axum router answers it as `passwordUpgrade`.
    pub fn upgradable(&self) -> bool {
        self.records.is_some()
    }

    /// Releases the account's open OPAQUE sign-in starts from the client's IP after a correct
    /// classic password (while both protocols run): a client that tried OPAQUE first and fell
    /// back to the classic protocol gets back the IP failure each start counted. The account's
    /// own count is cleared by the sign-in itself.
    async fn release(&self, user: UserId, client: &ClientInfo) -> AuthResult<()> {
        let (Some(records), Some(ip)) = (&self.records, client.ip()) else {
            return Ok(());
        };
        let states = records
            .release(user, ip_key(ip), self.ports.clock.now())
            .await?;
        for state in &states {
            self.guard.forgive(state.ip);
        }
        if !states.is_empty() {
            tracing::info!(user_id = %user, count = states.len(), "rsauth.opaque.released");
        }
        Ok(())
    }

    /// The rest of a sign-in after the correct password: clears the failures (a lock set during
    /// the check wins), refuses a disabled account, and issues the session, unless the verified
    /// password was replaced in the meantime, or the second step the account needs.
    async fn complete(
        &self,
        subject: &Subject,
        user: User,
        verified: Option<&PasswordCredential>,
        client: &ClientInfo,
        issue: bool,
    ) -> AuthResult<SignIn> {
        self.guard.succeed(subject).await?;
        if user.is_disabled() {
            return Err(AuthError::forbidden("This account is disabled."));
        }
        if let Some(mfa) = &self.mfa
            && let Some(step) = mfa.screen(&user, AuthMethod::Password, issue).await?
        {
            return Ok(step);
        }
        let signed = self.start(user, client).await?;
        self.confirm(&signed, verified).await?;
        Ok(SignIn::Session(Box::new(signed)))
    }

    /// Withdraws a new session whose password was changed or reset while the sign-in checked
    /// it: that change revoked the account's sessions before this one existed. The credential is
    /// read after the session is stored, so a change that lands later revokes it itself, and no
    /// sign-in with a replaced password keeps a session.
    async fn confirm(
        &self,
        signed: &SignedIn,
        verified: Option<&PasswordCredential>,
    ) -> AuthResult<()> {
        let current = self.ports.users.find(&signed.user.username).await?;
        let unchanged = current.is_some_and(|(user, credential)| {
            user.id == signed.user.id
                && credential.as_ref().map(|stored| stored.hash.as_str())
                    == verified.map(|stored| stored.hash.as_str())
        });
        if unchanged {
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

    /// Fails an attempt that has no lockout of its own: it still costs the dummy check (so the
    /// time spent reveals nothing) and counts against the client IP.
    async fn reject(&self, password: &Password, slot: Slot<'_>) -> AuthError {
        if let Err(error) = self.matches(password, None).await {
            return error;
        }
        slot.keep();
        AuthError::InvalidCredentials
    }

    /// Revokes the caller's current session; see [`SessionService::logout`].
    pub async fn logout(&self, principal: &Principal) -> AuthResult<()> {
        self.sessions.logout(principal).await
    }

    /// Checks a session token; see [`SessionService::verify`].
    pub async fn verify(&self, bearer: &str) -> AuthResult<Principal> {
        self.sessions.verify(bearer).await
    }

    /// Changes the caller's password after checking the current one, and revokes the caller's
    /// other sessions (the current one stays; a caller without a session keeps none) and, while
    /// `AUTH_MFA` is on, the account's open second-step challenges. A wrong current password
    /// counts toward the account lockout and fails as a validation error on `current`, so
    /// clients do not mistake it for an expired session. While the account has a second factor,
    /// the caller needs a recent `aal2` session (`StepUpRequired`); see `StepUp::check`.
    pub async fn change_password(
        &self,
        principal: &Principal,
        current: String,
        new: Password,
        client: &ClientInfo,
    ) -> AuthResult<()> {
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
        // A missing account means the caller's session is stale.
        let stale = |error| match error {
            AuthError::NotFound { .. } => AuthError::Unauthorized,
            other => other,
        };
        let subject = Subject::User(user.id);
        let seen = self.guard.begin(&subject).await.map_err(stale)?;
        let current = Password::candidate(current);
        if !self.matches(&current, credential.as_ref()).await? {
            slot.keep();
            return Err(match self.guard.fail(client, &subject, seen).await {
                AuthError::InvalidCredentials => {
                    AuthError::validation("current", "Current password is incorrect.")
                }
                other => other,
            });
        }
        self.guard.succeed(&subject).await.map_err(stale)?;
        let now = self.ports.clock.now();
        let hash = self.ports.hasher.hash(&new).await?;
        self.ports.users.set_password(user.id, hash, now).await?;
        let revoked = self
            .ports
            .sessions
            .delete_all(user.id, principal.session_id)
            .await?;
        self.step.revoke(user.id).await?;
        tracing::info!(user_id = %user.id, revoked, "rsauth.password.changed");
        Ok(())
    }

    /// The caller's active sessions; see [`SessionService::list`].
    pub async fn sessions(&self, principal: &Principal) -> AuthResult<Vec<Session>> {
        self.sessions.list(principal).await
    }

    /// Revokes one of the caller's sessions; see [`SessionService::revoke`].
    pub async fn revoke(&self, principal: &Principal, id: SessionId) -> AuthResult<()> {
        self.sessions.revoke(principal, id).await
    }

    /// Revokes the caller's other sessions; see [`SessionService::revoke_others`].
    pub async fn revoke_others(&self, principal: &Principal) -> AuthResult<u64> {
        self.sessions.revoke_others(principal).await
    }

    /// Deletes expired sessions and the sign-in failures of usernames without an account that
    /// no longer count ([`crate::Lockout::is_stale`]); returns how many rows in all.
    pub async fn purge(&self) -> AuthResult<u64> {
        let now = self.ports.clock.now();
        let sessions = self.sessions.purge().await?;
        let names = self
            .ports
            .users
            .prune(now - self.config.failure_window())
            .await?;
        Ok(sessions + names)
    }

    /// Verifies `password` against the credential, or against the dummy hash when there is none
    /// (so the time spent does not reveal it).
    async fn matches(
        &self,
        password: &Password,
        credential: Option<&PasswordCredential>,
    ) -> AuthResult<bool> {
        match credential {
            Some(credential) => self.ports.hasher.verify(password, &credential.hash).await,
            None => {
                if let Some(dummy) = &self.dummy {
                    self.ports.hasher.verify(password, dummy).await?;
                }
                Ok(false)
            }
        }
    }

    /// `ProtocolDisabled` while the classic protocol is off (`AUTH_PASSWORD_PROTOCOL=opaque`).
    fn classic(&self) -> AuthResult<()> {
        let protocol = self.config.password_protocol();
        if protocol.classic() {
            Ok(())
        } else {
            Err(AuthError::ProtocolDisabled {
                protocol: protocol.as_str(),
            })
        }
    }

    /// Issues a session for `user`.
    async fn start(&self, user: User, client: &ClientInfo) -> AuthResult<SignedIn> {
        self.sessions
            .start(user, AuthMethod::Password, client)
            .await
    }
}

#[cfg(test)]
mod races;
#[cfg(test)]
mod tests;
