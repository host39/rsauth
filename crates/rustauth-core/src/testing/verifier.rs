//! `FakeVerifier`: a Microsoft token verifier that accepts only the tokens a test registers.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use async_trait::async_trait;
use chrono::{DateTime, Utc};

use crate::entities::{Identity, IdentityKey, Provider};
use crate::error::{AuthError, AuthResult};
use crate::ports::IdentityVerifier;

/// The tenant of [`FakeVerifier::identity`].
pub const FAKE_TENANT: &str = "11111111-1111-1111-1111-111111111111";

#[derive(Debug, Default)]
pub struct FakeVerifier {
    tokens: Mutex<HashMap<String, Identity>>,
    calls: AtomicU64,
}

impl FakeVerifier {
    pub fn new() -> Self {
        Self::default()
    }

    /// Accepts `token` as naming `identity` from now on. Real access tokens are JSON Web
    /// Tokens, so give it a `.` (for example `jwt.alice`): the services send only such tokens to
    /// Microsoft sign-in.
    pub fn accept(&self, token: impl Into<String>, identity: Identity) {
        self.tokens
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(token.into(), identity);
    }

    /// A Microsoft identity in [`FAKE_TENANT`] with object id `subject`.
    pub fn identity(subject: &str, email: Option<&str>, name: Option<&str>) -> Identity {
        Identity::new(
            IdentityKey {
                provider: Provider::Microsoft,
                tenant: FAKE_TENANT.to_owned(),
                subject: subject.to_owned(),
            },
            email.map(str::to_owned),
            name.map(str::to_owned),
        )
    }

    /// How many tokens were checked, accepted or not.
    pub fn calls(&self) -> u64 {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl IdentityVerifier for FakeVerifier {
    async fn verify(&self, token: &str, _now: DateTime<Utc>) -> AuthResult<Identity> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.tokens
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(token)
            .cloned()
            .ok_or(AuthError::Unauthorized)
    }
}
