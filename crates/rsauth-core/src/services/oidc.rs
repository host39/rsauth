//! `OidcService`: the `oidc` sign-in method. The application's front end signs the person in at
//! an OpenID Connect provider (authorization code flow with PKCE) and hands the ID token it got,
//! with the nonce it started the flow with, to [`OidcService::sign_in`]. The
//! [`IdentityVerifier`] checks the token; the account linked to the issuer and subject is
//! loaded, or created on the first sign-in (pending unless `AUTH_OIDC_NEW_ACCOUNTS=active`);
//! and an RsAuth session is issued, which the client then uses like a password session.
//!
//! Built by `AuthService::new` only while `oidc` is enabled (`AUTH_METHODS`). While it is not,
//! nothing in this module runs: no route reaches it, no provider metadata or keys are fetched,
//! and the sessions it issued no longer verify.

use std::sync::Arc;

use chrono::{DateTime, Utc};

use crate::config::{NewAccounts, OidcConfig};
use crate::entities::{Identity, NewUser, Principal, User};
use crate::error::{AuthError, AuthResult};
use crate::ports::{Clock, IdentityRepository, IdentityVerifier, Ports, TokenIssuer};
use crate::services::inputs::SignedIn;
use crate::services::sessions::SessionService;
use crate::services::setup::Setup;
use crate::values::{AuthMethod, ClientInfo, Role, UserId};

/// Numbered username suffixes tried after the derived name (`jane_2` to `jane_5`), before random
/// ones.
const NUMBERED: std::ops::RangeInclusive<u32> = 2..=5;
/// Random username suffixes tried after the numbered ones.
const RANDOM: usize = 2;
/// Longest nonce accepted from a client.
const MAX_NONCE_CHARS: usize = 512;
/// Longest ID token accepted from a client.
const MAX_TOKEN_BYTES: usize = 16 * 1024;

pub struct OidcService {
    verifier: Arc<dyn IdentityVerifier>,
    identities: Arc<dyn IdentityRepository>,
    tokens: Arc<dyn TokenIssuer>,
    clock: Arc<dyn Clock>,
    sessions: Arc<SessionService>,
    /// The first-run setup token, shared with the other sign-in methods.
    setup: Arc<Setup>,
    config: OidcConfig,
}

impl OidcService {
    /// Needs [`Ports::oidc`] (the ID token verifier) and [`Ports::identities`].
    pub(crate) fn new(
        ports: &Ports,
        config: &OidcConfig,
        sessions: Arc<SessionService>,
        setup: Arc<Setup>,
    ) -> AuthResult<Self> {
        let (Some(verifier), Some(identities)) = (ports.oidc.clone(), ports.identities.clone())
        else {
            return Err(AuthError::internal(
                "rsauth.oidc.ports-missing",
                "OpenID Connect sign-in needs Ports::oidc and Ports::identities",
            ));
        };
        Ok(Self {
            verifier,
            identities,
            tokens: ports.tokens.clone(),
            clock: ports.clock.clone(),
            sessions,
            setup,
            config: config.clone(),
        })
    }

    /// The provider's settings: issuer, client id, and the name for sign-in screens.
    pub fn config(&self) -> &OidcConfig {
        &self.config
    }

    /// Exchanges an ID token for an RsAuth session. `nonce` is the value the client sent in its
    /// authorization request; the token's `nonce` claim must equal it. An invalid token or a
    /// nonce that does not match fails with `Unauthorized`; a disabled account with `Forbidden`;
    /// a missing or oversized `id_token` or `nonce` with a validation error. The first sign-in
    /// of someone without an account creates one (role `user`), linked to the issuer and
    /// subject; the session's principal is marked pending while the account waits for approval.
    pub async fn sign_in(
        &self,
        id_token: &str,
        nonce: &str,
        client: &ClientInfo,
    ) -> AuthResult<SignedIn> {
        if id_token.is_empty() || id_token.len() > MAX_TOKEN_BYTES {
            return Err(AuthError::validation(
                "idToken",
                "ID token is missing or too long.",
            ));
        }
        if nonce.is_empty() || nonce.chars().count() > MAX_NONCE_CHARS {
            return Err(AuthError::validation(
                "nonce",
                "Nonce is missing or too long.",
            ));
        }
        let now = self.clock.now();
        let identity = self.verifier.verify(id_token, now).await?;
        // Compared as hashes, in constant time.
        let expected = self.tokens.hash(nonce);
        let matches = identity
            .nonce
            .as_deref()
            .is_some_and(|claim| self.tokens.hash(claim).matches(&expected));
        if !matches {
            tracing::debug!(reason = "nonce mismatch", "rsauth.oidc.token-rejected");
            return Err(AuthError::Unauthorized);
        }
        let user = match self.identities.find(&identity.key).await? {
            Some(user) => user,
            None => self.provision(&identity, now).await?,
        };
        if user.is_disabled() {
            return Err(AuthError::forbidden("This account is disabled."));
        }
        let signed = self.sessions.start(user, AuthMethod::Oidc, client).await?;
        tracing::info!(user_id = %signed.user.id, ip = ?client.ip(), "rsauth.oidc.signed-in");
        Ok(signed)
    }

    /// First-run setup with OpenID Connect sign-in: when `setup_token` matches and no active
    /// administrator exists yet, the caller's account becomes an approved administrator. Fails
    /// with `SetupRequired` for a wrong token and `Forbidden` once an administrator exists or
    /// when the caller did not sign in with OpenID Connect.
    pub async fn setup(
        &self,
        principal: &Principal,
        setup_token: Option<&str>,
    ) -> AuthResult<User> {
        if principal.method != AuthMethod::Oidc {
            return Err(AuthError::forbidden(
                "Setup on this route needs an OpenID Connect sign-in.",
            ));
        }
        if !self.setup.accepts(setup_token) {
            return Err(AuthError::SetupRequired);
        }
        let user = self
            .identities
            .claim(principal.user_id, self.clock.now())
            .await?;
        tracing::info!(user_id = %user.id, "rsauth.setup.claimed");
        Ok(user)
    }

    /// Creates the account of a first sign-in, trying the derived username, then numbered and
    /// random suffixes while one is taken.
    async fn provision(&self, identity: &Identity, now: DateTime<Utc>) -> AuthResult<User> {
        let pending = self.config.new_accounts() == NewAccounts::Pending;
        let numbered = NUMBERED.map(|number| Some(number.to_string()));
        let random = (0..RANDOM).map(|_| Some(random_suffix()));
        for suffix in std::iter::once(None).chain(numbered).chain(random) {
            let username = identity.username(suffix.as_deref());
            let user = NewUser {
                id: UserId::generate(),
                display_name: identity.display_name(&username),
                username,
                role: Role::User,
                created_at: now,
            };
            match self.identities.link(&identity.key, user, pending).await {
                Ok((user, created)) => {
                    if created {
                        tracing::info!(user_id = %user.id, pending, "rsauth.oidc.account-created");
                    }
                    return Ok(user);
                }
                Err(AuthError::UsernameTaken) => {}
                Err(error) => return Err(error),
            }
        }
        Err(AuthError::internal(
            "rsauth.oidc.username-unavailable",
            "every username tried for a new account was taken",
        ))
    }
}

/// Eight hex digits from the random part of a fresh UUID v7.
fn random_suffix() -> String {
    let simple = UserId::generate().as_uuid().simple().to_string();
    simple[simple.len() - 8..].to_owned()
}

#[cfg(test)]
mod tests;
