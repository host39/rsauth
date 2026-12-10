//! RsAuth WebAuthn adapter (ADR-009): the checks of security key and passkey ceremonies, for
//! two-factor authentication now and passkey sign-in later.
//!
//! - [`WebAuthnVerifier`] implements the core `PasskeyVerifier` port. Registration: the client
//!   data (type `webauthn.create`, the ceremony's challenge, an allowed origin, no cross-origin
//!   frame), the authenticator data (relying party id hash, user presence, user verification when
//!   required, backup flags, an attested credential with a supported COSE key), and the
//!   attestation statement in the formats `none` and `packed` (self attestation, or an `x5c`
//!   certificate whose key signs; the chain is not checked against trust anchors, since RsAuth
//!   takes no decision on the authenticator model). Assertion: the client data (type
//!   `webauthn.get`), the authenticator data, and the signature with the stored key.
//! - Algorithms: ES256 (ECDSA P-256 with SHA-256), EdDSA (Ed25519), and RS256 (RSASSA-PKCS1-v1_5
//!   with SHA-256, keys of 2048 bits or more).
//!
//! Pure computation on bytes, on ring and serde: no OpenSSL or other system library, no IO. The
//! core decides which challenge, relying party, and key apply, and keeps the rules around the
//! answer (single-use ceremonies, signature counters, lockout). This crate must not depend on
//! database, HTTP, or other adapter crates (`make boundaries`).

mod attestation;
mod cbor;
mod client;
mod cose;
mod data;
mod der;
mod verifier;

pub use crate::verifier::WebAuthnVerifier;
