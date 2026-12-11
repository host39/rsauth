//! In-memory fakes of every port (enabled by the `testing` feature) for unit tests in this
//! workspace and in applications. Never use them in production: the OPAQUE fake keeps passwords
//! in the clear and the tokens are predictable.
//!
//! ```
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! use rsauth_core::testing::Fakes;
//! use rsauth_core::{AuthConfig, AuthService};
//!
//! let fakes = Fakes::new();
//! let config = AuthConfig::builder()
//!     .setup_token("a-long-enough-setup-token")
//!     .opaque_setup(Fakes::SETUP)
//!     .build()?;
//! let auth = AuthService::new(fakes.ports(), config).await?;
//! # let _ = auth;
//! # Ok(())
//! # }
//! ```

mod clock;
mod keys;
mod mailer;
mod opaque;
mod store;
mod tokens;
mod verifier;

use std::sync::Arc;

pub use crate::testing::clock::FakeClock;
pub use crate::testing::keys::{FAKE_PRESENT, FakeKeys};
pub use crate::testing::mailer::FakeMailer;
pub use crate::testing::opaque::FakeOpaque;
pub use crate::testing::store::MemoryStore;
pub use crate::testing::tokens::FakeTokens;
pub use crate::testing::verifier::{FAKE_ISSUER, FAKE_TENANT, FakeVerifier};

use crate::ports::Ports;

/// One of each fake, sharing state the way the real adapters share a database.
#[derive(Clone, Debug, Default)]
pub struct Fakes {
    pub clock: Arc<FakeClock>,
    pub store: Arc<MemoryStore>,
    pub tokens: Arc<FakeTokens>,
    pub verifier: Arc<FakeVerifier>,
    /// Checks OpenID Connect ID tokens (used only while the configuration enables `oidc`).
    pub oidc: Arc<FakeVerifier>,
    /// Keeps the mail of email sign-in (used only while the configuration enables `email`).
    pub mailer: Arc<FakeMailer>,
    /// Checks security key responses (used only while security keys are a second factor).
    pub keys: Arc<FakeKeys>,
    /// Plays the OPAQUE server (used only while password sign-in is enabled).
    pub opaque: Arc<FakeOpaque>,
}

impl Fakes {
    /// A valid `AUTH_OPAQUE_SETUP` for tests with [`FakeOpaque`] (its suite, then 128 bytes as
    /// base64url), which password sign-in requires. Never use it in production.
    pub const SETUP: &'static str = "fake-v1:BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU";

    /// Another setup for [`FakeOpaque`]: 128 copies of `byte` (the fake's server key is the
    /// first 32 bytes, so setups of different bytes have different keys).
    pub fn setup(byte: u8) -> String {
        format!(
            "{}:{}",
            FakeOpaque::SUITE,
            crate::values::base64::encode(&[byte; 128])
        )
    }

    pub fn new() -> Self {
        Self::default()
    }

    /// The fakes as service ports. `store` serves as every repository, `verifier` checks
    /// Microsoft tokens and `oidc` OpenID Connect ID tokens (`store` records the exchanged
    /// ones), and `mailer` keeps the mail of email sign-in, whose codes `tokens` hashes (each
    /// used only while the configuration enables its method). `store` also keeps vaults, whose
    /// proofs `tokens` hashes (used only while the vault is on), and second factors, whose
    /// cipher and MACs `tokens` fakes (used only while `AUTH_MFA` is on), and security keys,
    /// whose responses `keys` checks (used only while `AUTH_MFA_WEBAUTHN` is on), and OPAQUE records,
    /// whose protocol `opaque` fakes (used only while password sign-in is enabled).
    pub fn ports(&self) -> Ports {
        Ports::new(
            self.store.clone(),
            self.store.clone(),
            self.tokens.clone(),
            self.clock.clone(),
        )
        .identities(self.store.clone())
        .microsoft(self.verifier.clone())
        .oidc(self.oidc.clone())
        .emails(self.store.clone())
        .mailer(self.mailer.clone())
        .keyed(self.tokens.clone())
        .replays(self.store.clone())
        .vaults(self.store.clone())
        .digest(self.tokens.clone())
        .mfa(self.store.clone())
        .mfa_crypto(self.tokens.clone())
        .passkeys(self.store.clone())
        .webauthn(self.keys.clone())
        .opaque_records(self.store.clone())
        .opaque(self.opaque.clone())
        .signups(self.store.clone())
    }
}
