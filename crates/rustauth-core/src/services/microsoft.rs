//! `MicrosoftService`: the `microsoft` sign-in method. Every request presents a Microsoft Entra ID
//! access token; the [`IdentityVerifier`] checks it, and the account linked to the person's
//! tenant and object id is loaded, or created on their first sign-in (pending unless
//! `AUTH_MICROSOFT_NEW_ACCOUNTS=active`, so the application decides what a new person may do).
//!
//! Built by `AuthService::new` only while `microsoft` is enabled (`AUTH_METHODS`). While it is
//! not, nothing in this module runs: no route reaches it, no signing keys are fetched, and JSON
//! Web Tokens are refused before they are read.

use std::sync::Arc;

use chrono::{DateTime, Utc};

use crate::config::{MicrosoftConfig, NewAccounts};
use crate::entities::{Identity, NewUser, Principal, User};
use crate::error::{AuthError, AuthResult};
use crate::ports::{Clock, IdentityRepository, IdentityVerifier, Ports};
use crate::services::setup::Setup;
use crate::values::{AuthMethod, Role, UserId};

/// Numbered username suffixes tried after the derived name (`jane_2` to `jane_5`), before random
/// ones.
const NUMBERED: std::ops::RangeInclusive<u32> = 2..=5;
/// Random username suffixes tried after the numbered ones.
const RANDOM: usize = 2;

pub struct MicrosoftService {
    verifier: Arc<dyn IdentityVerifier>,
    identities: Arc<dyn IdentityRepository>,
    clock: Arc<dyn Clock>,
    /// The first-run setup token, shared with the other sign-in methods.
    setup: Arc<Setup>,
    new_accounts: NewAccounts,
}

impl MicrosoftService {
    /// Needs [`Ports::microsoft`] (the token verifier) and [`Ports::identities`].
    pub(crate) fn new(
        ports: &Ports,
        config: &MicrosoftConfig,
        setup: Arc<Setup>,
    ) -> AuthResult<Self> {
        let (Some(verifier), Some(identities)) =
            (ports.microsoft.clone(), ports.identities.clone())
        else {
            return Err(AuthError::internal(
                "rustauth.microsoft.ports-missing",
                "Microsoft sign-in needs Ports::microsoft and Ports::identities",
            ));
        };
        Ok(Self {
            verifier,
            identities,
            clock: ports.clock.clone(),
            setup,
            new_accounts: config.new_accounts(),
        })
    }

    /// Checks a Microsoft access token and returns the caller. An invalid token fails with
    /// `Unauthorized`; a disabled account with `Forbidden`. The first token of someone without
    /// an account creates one (role `user`), linked to their tenant and object id; the principal
    /// is marked pending while the account waits for approval.
    pub async fn verify(&self, token: &str) -> AuthResult<Principal> {
        let now = self.clock.now();
        let identity = self.verifier.verify(token, now).await?;
        let user = match self.identities.find(&identity.key).await? {
            Some(user) => user,
            None => self.provision(&identity, now).await?,
        };
        if user.is_disabled() {
            return Err(AuthError::forbidden("This account is disabled."));
        }
        let pending = user.is_pending();
        Ok(
            Principal::external(user.id, user.username, user.role, AuthMethod::Microsoft)
                .pending(pending),
        )
    }

    /// First-run setup with Microsoft sign-in: when `setup_token` matches and no active
    /// administrator exists yet, the caller's account becomes an approved administrator. Fails
    /// with `SetupRequired` for a wrong token and `Forbidden` once an administrator exists or
    /// when the caller did not sign in with Microsoft.
    pub async fn setup(
        &self,
        principal: &Principal,
        setup_token: Option<&str>,
    ) -> AuthResult<User> {
        if principal.method != AuthMethod::Microsoft {
            return Err(AuthError::forbidden(
                "Setup on this route needs a Microsoft sign-in.",
            ));
        }
        if !self.setup.accepts(setup_token) {
            return Err(AuthError::SetupRequired);
        }
        let user = self
            .identities
            .claim(principal.user_id, self.clock.now())
            .await?;
        tracing::info!(user_id = %user.id, "rustauth.setup.claimed");
        Ok(user)
    }

    /// Creates the account of a first sign-in, trying the derived username, then numbered and
    /// random suffixes while one is taken.
    async fn provision(&self, identity: &Identity, now: DateTime<Utc>) -> AuthResult<User> {
        let pending = self.new_accounts == NewAccounts::Pending;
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
                        tracing::info!(user_id = %user.id, pending, "rustauth.microsoft.account-created");
                    }
                    return Ok(user);
                }
                Err(AuthError::UsernameTaken) => {}
                Err(error) => return Err(error),
            }
        }
        Err(AuthError::internal(
            "rustauth.microsoft.username-unavailable",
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
