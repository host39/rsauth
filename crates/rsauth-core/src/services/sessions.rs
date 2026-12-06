//! `SessionService`: the opaque session tokens that password sign-in and OpenID Connect sign-in
//! issue (verification, listing, revocation, purging).
//!
//! Built by `AuthService::new` only while a method that issues sessions (`password` or `oidc`)
//! is enabled. A session verifies only while every method it was established with is enabled,
//! so turning a method off ends its sessions (they verify again if it is turned back on within
//! their lifetime) without touching the other method's.

use std::sync::Arc;

use chrono::{DateTime, Utc};

use crate::config::AuthConfig;
use crate::entities::{Principal, Session, User};
use crate::error::{AuthError, AuthResult};
use crate::ports::{Clock, Ports, SessionRepository, TokenIssuer};
use crate::services::inputs::SignedIn;
use crate::services::stepup::StepUp;
use crate::values::{Assurance, AuthMethod, ClientInfo, SessionId};

pub struct SessionService {
    sessions: Arc<dyn SessionRepository>,
    tokens: Arc<dyn TokenIssuer>,
    clock: Arc<dyn Clock>,
    /// Closes the second-step challenges when the other sessions are revoked (`AUTH_MFA`).
    step: StepUp,
    config: AuthConfig,
}

impl SessionService {
    pub(crate) fn new(ports: &Ports, config: AuthConfig) -> Self {
        Self {
            sessions: ports.sessions.clone(),
            tokens: ports.tokens.clone(),
            clock: ports.clock.clone(),
            step: StepUp::new(ports, &config),
            config,
        }
    }

    /// Issues a session for `user`, established with `method`.
    pub(crate) async fn start(
        &self,
        user: User,
        method: AuthMethod,
        client: &ClientInfo,
    ) -> AuthResult<SignedIn> {
        self.establish(user, vec![method], Assurance::Aal1, client)
            .await
    }

    /// Issues a session for `user`, established with `methods` (the first method first, then
    /// any second factor) at `assurance`.
    pub(crate) async fn establish(
        &self,
        user: User,
        methods: Vec<AuthMethod>,
        assurance: Assurance,
        client: &ClientInfo,
    ) -> AuthResult<SignedIn> {
        let method = methods.first().copied().unwrap_or(AuthMethod::Password);
        let now = self.clock.now();
        let (token, token_hash) = self.tokens.issue();
        let session = Session {
            id: SessionId::generate(),
            user_id: user.id,
            token_hash,
            methods,
            assurance,
            created_at: now,
            last_used_at: now,
            expires_at: self.expiry(now, now),
            user_agent: client.user_agent().to_owned(),
            ip: client.ip(),
            stepped_up_at: None,
        };
        self.sessions.insert(&session).await?;
        tracing::info!(
            user_id = %user.id,
            session_id = %session.id,
            method = %method,
            "rsauth.session.created"
        );
        Ok(SignedIn {
            token,
            session,
            user,
        })
    }

    /// Withdraws a session that was just issued (a sign-in that turned out to be superseded).
    pub(crate) async fn withdraw(&self, signed: &SignedIn) -> AuthResult<()> {
        self.sessions
            .delete(signed.user.id, signed.session.id)
            .await?;
        Ok(())
    }

    /// Checks a session token: hashes it, loads the session with its user, and rejects expired
    /// sessions, sessions of a sign-in method that is not enabled, and disabled or deleted users.
    /// A session used more than the touch interval (an hour) after its last write slides
    /// forward: `ttl` from now, never past `max` from creation. The principal carries the method
    /// the session was established with and its creation time (`signed_in_at`), and is marked
    /// pending when the account waits for approval.
    pub async fn verify(&self, bearer: &str) -> AuthResult<Principal> {
        if bearer.is_empty() {
            return Err(AuthError::Unauthorized);
        }
        let hash = self.tokens.hash(bearer);
        let Some((session, user)) = self.sessions.find(&hash).await? else {
            return Err(AuthError::Unauthorized);
        };
        // Every sign-in method the session was established with must be enabled (second
        // factors are not sign-in methods). A session whose methods this release does not know
        // (all skipped when read) has none and fails too.
        let Some(&method) = session.methods.iter().find(|method| !method.is_factor()) else {
            return Err(AuthError::Unauthorized);
        };
        if !session
            .methods
            .iter()
            .all(|method| method.is_factor() || self.config.enabled(*method))
        {
            return Err(AuthError::Unauthorized);
        }
        // A second factor counts only while two-factor authentication is on.
        let assurance = if self.config.mfa().is_some() {
            session.assurance
        } else {
            Assurance::Aal1.min(session.assurance)
        };
        let now = self.clock.now();
        if !session.is_active(now, self.config.session_max()) || user.is_disabled() {
            return Err(AuthError::Unauthorized);
        }
        if now - session.last_used_at >= self.config.touch_interval() {
            let expires_at = self.expiry(session.created_at, now);
            // A failed touch only delays the slide; the request itself is valid.
            if let Err(error) = self.sessions.touch(session.id, now, expires_at).await {
                tracing::warn!(
                    error = %error,
                    session_id = %session.id,
                    "rsauth.session.touch-failed"
                );
            }
        }
        let pending = user.is_pending();
        let mut principal = Principal::new(user.id, user.username, user.role, session.id)
            .assurance(assurance)
            .method(method)
            .pending(pending)
            .signed_in(session.created_at);
        if let Some(at) = session.stepped_up_at
            && self.config.mfa().is_some()
        {
            principal = principal.stepped_up(at);
        }
        Ok(principal)
    }

    /// Revokes the caller's current session. A caller verified by an identity provider's token
    /// on every request has none: `Forbidden`.
    pub async fn logout(&self, principal: &Principal) -> AuthResult<()> {
        let Some(session_id) = principal.session_id else {
            return Err(AuthError::forbidden(
                "This sign-in has no session to end. Sign out with your identity provider.",
            ));
        };
        self.sessions.delete(principal.user_id, session_id).await?;
        tracing::info!(
            user_id = %principal.user_id,
            session_id = %session_id,
            "rsauth.session.revoked"
        );
        Ok(())
    }

    /// The caller's active sessions, most recently used first. Compare `id` with
    /// `principal.session_id` to flag the current one (a caller verified by an identity
    /// provider's token on every request has none).
    pub async fn list(&self, principal: &Principal) -> AuthResult<Vec<Session>> {
        let now = self.clock.now();
        let max = self.config.session_max();
        let mut sessions: Vec<Session> = self
            .sessions
            .list(principal.user_id)
            .await?
            .into_iter()
            .filter(|session| session.is_active(now, max))
            .collect();
        sessions.sort_by_key(|session| std::cmp::Reverse(session.last_used_at));
        Ok(sessions)
    }

    /// Revokes one of the caller's sessions (`NotFound` if it is not theirs).
    pub async fn revoke(&self, principal: &Principal, id: SessionId) -> AuthResult<()> {
        if !self.sessions.delete(principal.user_id, id).await? {
            return Err(AuthError::not_found("Session"));
        }
        tracing::info!(user_id = %principal.user_id, session_id = %id, "rsauth.session.revoked");
        Ok(())
    }

    /// Revokes every session of the caller except the current one (all of them for a caller
    /// without a session) and, while `AUTH_MFA` is on, the account's open second-step
    /// challenges; returns how many sessions.
    pub async fn revoke_others(&self, principal: &Principal) -> AuthResult<u64> {
        let revoked = self
            .sessions
            .delete_all(principal.user_id, principal.session_id)
            .await?;
        self.step.revoke(principal.user_id).await?;
        tracing::info!(user_id = %principal.user_id, revoked, "rsauth.session.revoked-others");
        Ok(revoked)
    }

    /// Deletes expired sessions; returns how many.
    pub async fn purge(&self) -> AuthResult<u64> {
        self.sessions.purge_expired(self.clock.now()).await
    }

    /// The sliding expiry at `now`, capped by the absolute lifetime from `created_at`.
    fn expiry(&self, created_at: DateTime<Utc>, now: DateTime<Utc>) -> DateTime<Utc> {
        (now + self.config.session_ttl()).min(created_at + self.config.session_max())
    }
}
