//! RsAuth crypto adapters that implement `rsauth-core` ports.
//!
//! - [`Argon2Hasher`] (`PasswordHasher`): Argon2id with the `argon2` defaults (m = 19 MiB, t = 2,
//!   p = 1), run in `spawn_blocking` behind a small semaphore.
//! - [`RandomTokens`] (`TokenIssuer`): 256-bit session tokens from the OS RNG (base64url, no
//!   padding) and their SHA-256 hashes, which are the only form ever stored.
//! - [`HmacHasher`] (`KeyedHasher`): HMAC-SHA256 keyed by a server secret, for the codes and
//!   link tokens of email sign-in.
//! - [`MfaCipher`] (`MfaCrypto`): XChaCha20-Poly1305 for authenticator secrets, HMAC-SHA1 for
//!   TOTP codes, HMAC-SHA256 for recovery codes, and OS randomness, for two-factor
//!   authentication (`AUTH_MFA`).
//!
//! This crate must not depend on HTTP or database crates (`make boundaries`).

pub mod digest;
pub mod hasher;
pub mod keyed;
pub mod mfa;
pub mod tokens;

pub use crate::digest::ShaDigest;
pub use crate::hasher::Argon2Hasher;
pub use crate::keyed::HmacHasher;
pub use crate::mfa::MfaCipher;
pub use crate::tokens::RandomTokens;
