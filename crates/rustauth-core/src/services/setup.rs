//! `Setup`: the first-run setup token. While no active administrator exists, the first one
//! presents it with whichever sign-in method is enabled (password registration, or the Microsoft
//! setup route).

use std::sync::Arc;

use crate::config::AuthConfig;
use crate::error::AuthResult;
use crate::ports::{Ports, TokenIssuer};
use crate::values::TokenHash;

pub(crate) struct Setup {
    tokens: Arc<dyn TokenIssuer>,
    /// Hash of the setup token (configured or generated), compared in constant time.
    hash: TokenHash,
}

impl Setup {
    /// Hashes the configured setup token, or generates one. A generated token is logged once
    /// (`rustauth.setup.token-issued`) while no active administrator exists, so the operator can
    /// create the first one. With several instances, configure `AUTH_SETUP_TOKEN` instead: each
    /// instance would generate its own.
    pub(crate) async fn new(ports: &Ports, config: &AuthConfig) -> AuthResult<Self> {
        let tokens = ports.tokens.clone();
        let hash = match config.setup_token() {
            Some(token) => tokens.hash(token),
            None => {
                let (token, hash) = tokens.issue();
                if ports.users.administrators().await? == 0 {
                    tracing::info!(setup_token = token.expose(), "rustauth.setup.token-issued");
                }
                hash
            }
        };
        Ok(Self { tokens, hash })
    }

    /// Whether `token` is the setup token.
    pub(crate) fn accepts(&self, token: Option<&str>) -> bool {
        token.is_some_and(|token| self.tokens.hash(token).matches(&self.hash))
    }
}
