//! `MicrosoftVerifier`: checks Microsoft Entra ID v2.0 access tokens against the tenant's signing
//! keys and the application registration, and returns the identity they name.

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use rustauth_core::{
    AuthError, AuthResult, Identity, IdentityKey, IdentityVerifier, MicrosoftConfig, Provider,
};
use uuid::Uuid;

use crate::fetch::{HttpsKeys, KeySource};
use crate::keys::{Keys, Timing};
use crate::token::{self, Claims, Reason};

/// Clock skew tolerated on `exp` and `nbf`, in seconds.
const LEEWAY_SECS: i64 = 60;
/// Longest email address kept from a token.
const MAX_EMAIL_CHARS: usize = 320;

/// Checks access tokens of one application registration in one tenant:
///
/// - the signature: RS256 only, with a key from the tenant's published key set;
/// - `ver` `2.0`, `iss` `https://<host>/<tenant-id>/v2.0`, and `tid` the tenant id;
/// - `aud` one of [`MicrosoftConfig::audiences`], and `azp` one of [`MicrosoftConfig::clients`]
///   when that list is set;
/// - `exp` and `nbf`, with a minute of clock skew;
/// - `scp` (delegated tokens only, so app-only tokens are refused) lists
///   [`MicrosoftConfig::scope`];
/// - `oid`, the person's object id, a GUID.
///
/// Any failure is `AuthError::Unauthorized`, logged at debug level as
/// `rustauth.microsoft.token-rejected` with a reason and never with the token. The claims are
/// read only after the signature checks out.
pub struct MicrosoftVerifier {
    keys: Keys,
    issuer: String,
    tenant: String,
    audiences: Vec<String>,
    clients: Vec<String>,
    scope: String,
}

impl MicrosoftVerifier {
    /// A verifier for `config` that fetches the tenant's keys over HTTPS from the cloud's
    /// sign-in host ([`HttpsKeys`]). Fails with `rustauth.microsoft.client-failed` when the
    /// HTTPS client cannot be built (for example an unsupported proxy).
    pub fn new(config: &MicrosoftConfig) -> AuthResult<Self> {
        let source = HttpsKeys::new(&config.keys_url())
            .map_err(|error| AuthError::internal("rustauth.microsoft.client-failed", error))?;
        Ok(Self::with_source(config, Arc::new(source)))
    }

    /// A verifier for `config` that gets the tenant's keys from `source` (a client of the
    /// application's own, or fixed keys).
    pub fn with_source(config: &MicrosoftConfig, source: Arc<dyn KeySource>) -> Self {
        Self::with_timing(config, source, Timing::default())
    }

    pub(crate) fn with_timing(
        config: &MicrosoftConfig,
        source: Arc<dyn KeySource>,
        timing: Timing,
    ) -> Self {
        let issuer = config.issuer();
        Self {
            keys: Keys::new(source, &issuer, config.tenant_id(), timing),
            issuer,
            tenant: config.tenant_id().to_owned(),
            audiences: config.audiences(),
            clients: config.clients().to_vec(),
            scope: config.scope().to_owned(),
        }
    }

    /// The identity of verified `claims`, or why they do not qualify at Unix time `now`.
    fn check(&self, claims: Claims, now: i64) -> Result<Identity, Reason> {
        if claims.ver.as_deref() != Some("2.0") {
            return Err("not a v2.0 token");
        }
        if claims.iss.as_deref() != Some(self.issuer.as_str()) {
            return Err("wrong issuer");
        }
        if claims.tid.as_deref() != Some(self.tenant.as_str()) {
            return Err("wrong tenant");
        }
        if !claims
            .aud
            .as_ref()
            .is_some_and(|audience| audience.any(&self.audiences))
        {
            return Err("wrong audience");
        }
        if !self.clients.is_empty() {
            let client = claims
                .azp
                .as_deref()
                .and_then(|azp| Uuid::try_parse(azp).ok())
                .map(|azp| azp.hyphenated().to_string());
            if !client.is_some_and(|client| self.clients.contains(&client)) {
                return Err("client app not allowed");
            }
        }
        let expires = claims.exp.ok_or("no expiry")?;
        if now >= expires.saturating_add(LEEWAY_SECS) {
            return Err("expired");
        }
        if claims
            .nbf
            .is_some_and(|not_before| now.saturating_add(LEEWAY_SECS) < not_before)
        {
            return Err("not yet valid");
        }
        let scopes = claims.scp.as_deref().ok_or("no delegated scope")?;
        if !scopes.split(' ').any(|scope| scope == self.scope) {
            return Err("missing scope");
        }
        let subject = claims
            .oid
            .as_deref()
            .and_then(|oid| Uuid::try_parse(oid).ok())
            .filter(|oid| !oid.is_nil())
            .ok_or("no object id")?
            .hyphenated()
            .to_string();
        let email = [claims.preferred_username, claims.email, claims.upn]
            .into_iter()
            .flatten()
            .map(|value| value.trim().to_lowercase())
            .find(|value| value.contains('@') && value.chars().count() <= MAX_EMAIL_CHARS);
        let name = claims
            .name
            .map(|name| name.trim().to_owned())
            .filter(|name| !name.is_empty());
        let key = IdentityKey {
            provider: Provider::Microsoft,
            tenant: self.tenant.clone(),
            subject,
        };
        Ok(Identity::new(key, email, name))
    }
}

#[async_trait]
impl IdentityVerifier for MicrosoftVerifier {
    async fn verify(&self, token: &str, now: DateTime<Utc>) -> AuthResult<Identity> {
        let parts = token::split(token).map_err(reject)?;
        let Some(key) = self.keys.get(&parts.kid).await? else {
            return Err(reject("unknown signing key"));
        };
        if !key.verify(parts.signed.as_bytes(), &parts.signature) {
            return Err(reject("bad signature"));
        }
        let claims = token::claims(parts.payload).map_err(reject)?;
        self.check(claims, now.timestamp()).map_err(reject)
    }
}

fn reject(reason: Reason) -> AuthError {
    tracing::debug!(reason, "rustauth.microsoft.token-rejected");
    AuthError::Unauthorized
}

#[cfg(test)]
mod tests;
