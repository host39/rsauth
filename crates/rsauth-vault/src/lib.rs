//! RsAuth end-to-end encryption vault, client side (ADR-007).
//!
//! A client makes the data key ([`Keys::generate`]), wraps it into one slot per secret (a
//! passphrase through Argon2id, a recovery key, a security key's PRF output), seals the header,
//! and sends only opaque values to the server ([`Keys::create`]). Any one slot unlocks it again
//! ([`unlock`]), which also checks the seal, so a server that changes, drops, or rolls back
//! slots is noticed. Changes carry the proof of key possession ([`Keys::change`],
//! [`Keys::rotate`], [`Keys::disable`]). Applications encrypt their own data with
//! [`Keys::encrypt`] under a label of their own.
//!
//! Every primitive comes from RustCrypto (`chacha20poly1305`, `argon2`, `hkdf`, `hmac`,
//! `sha2`); this crate fixes formats and associated data. It does no IO: the caller passes
//! randomness in ([`Random`]). It builds for `wasm32-unknown-unknown`.

pub mod encoding;
pub mod error;
pub mod frame;
pub mod kdf;
pub mod key;
pub mod keys;
pub mod recovery;
pub mod slot;

#[cfg(test)]
mod tests;

pub use crate::error::VaultError;
pub use crate::kdf::KdfParams;
pub use crate::key::{DataKey, Kid};
pub use crate::keys::{Change, Changes, Disable, Header, Keys, Legacy, NewVault, Rotation, unlock};
pub use crate::recovery::RecoveryKey;
pub use crate::slot::{SCHEME, Secret, Slot, SlotKind, new_id, new_prf_salt};

/// A source of cryptographically secure random bytes: the operating system or
/// `crypto.getRandomValues` in applications, a fixed stream in tests.
pub trait Random {
    fn fill(&mut self, bytes: &mut [u8]);
}

impl<F: FnMut(&mut [u8])> Random for F {
    fn fill(&mut self, bytes: &mut [u8]) {
        self(bytes);
    }
}

/// `N` random bytes.
pub(crate) fn random<const N: usize>(source: &mut dyn Random) -> [u8; N] {
    let mut bytes = [0u8; N];
    source.fill(&mut bytes);
    bytes
}
