//! RsAuth Microsoft sign-in adapter: checks Microsoft Entra ID access tokens.
//!
//! - [`MicrosoftVerifier`] implements the core `IdentityVerifier` port: RS256 signatures with
//!   the tenant's published keys, then the issuer, tenant, audience, scope, and lifetime of
//!   v2.0 access tokens, as configured by `rsauth_core::MicrosoftConfig`.
//! - [`HttpsKeys`] fetches the tenant's key set over HTTPS (hyper and rustls on aws-lc-rs,
//!   hybrid post-quantum key exchange `X25519MLKEM768` first, honouring `HTTPS_PROXY`), the
//!   library's only outbound request; [`KeySource`] lets an application supply the keys another
//!   way.
//!
//! The `rsauth` facade builds this verifier only while `microsoft` is in `AUTH_METHODS`. This
//! crate must not depend on database, HTTP framework, or other adapter crates
//! (`make boundaries`).

mod fetch;
#[cfg(test)]
mod fixture;
mod keys;
mod token;
mod verifier;

pub use crate::fetch::{HttpsKeys, KeySource};
pub use crate::verifier::MicrosoftVerifier;
