//! RsAuth OpenID Connect sign-in adapter: checks ID tokens of any standards-compliant provider,
//! configured by its issuer URL.
//!
//! - [`OidcVerifier`] implements the core `IdentityVerifier` port: the signature with a key of
//!   the provider's published key set and one of the configured algorithms (never `none` or
//!   HMAC), then `iss`, `aud`, `azp`, `exp`, `nbf`, `iat`, and `sub`, as configured by
//!   `rsauth_core::OidcConfig`. The `nonce` claim is handed to the core service, which compares
//!   it with the client's.
//! - The provider's metadata (`/.well-known/openid-configuration`) and key set are fetched by
//!   [`HttpsDocuments`] (hyper and rustls on aws-lc-rs, hybrid post-quantum key exchange
//!   `X25519MLKEM768` first, honouring `HTTPS_PROXY`), only from the issuer's origin (or the
//!   pinned key set URL); [`DocumentSource`] lets an application fetch them another way.
//!
//! The `rsauth` facade builds this verifier only while `oidc` is in `AUTH_METHODS`. This crate
//! must not depend on database, HTTP framework, or other adapter crates (`make boundaries`).

mod discovery;
mod fetch;
#[cfg(test)]
mod fixture;
mod keys;
mod token;
mod verifier;

pub use crate::fetch::{DocumentSource, HttpsDocuments};
pub use crate::verifier::OidcVerifier;
