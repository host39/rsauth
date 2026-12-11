//! Password slots (ADR-016): the data key wrapped under a key derived from OPAQUE's export key,
//! the 64 bytes an OPAQUE registration or sign-in gives the client and never the server
//! (`rsauth::opaque::Registered::export_key`, `LoggedIn::export_key`, or `exportKey` of
//! `@serenity-kit/opaque`).
//!
//! The key is `HKDF-SHA256(export_key, salt, info "rsauth/vault/kek/password/v1")` with the
//! slot's own random salt. The export key changes with every registration of the account's
//! password (a change, a reset, a new server setup), so a slot opens only with the export key of
//! the registration it was made with: after a change the client rewraps it at once
//! ([`crate::Keys::password`] and a replace), and a slot left behind fails to open with
//! [`crate::VaultError::StalePassword`].

use zeroize::Zeroizing;

use crate::error::VaultError;
use crate::key::{KEY_BYTES, hkdf};
use crate::{Random, random};

/// Size of an OPAQUE export key (SHA-512 output, the suite `opaque-v1`).
pub const EXPORT_KEY_BYTES: usize = 64;
/// Size of a new password slot salt.
pub const SALT_BYTES: usize = 32;
/// Shortest and longest salt accepted (the server's bounds).
pub const SALT_RANGE: std::ops::RangeInclusive<usize> = 16..=64;
/// The HKDF info of the key: the kind and the format version.
pub const INFO: &str = "rsauth/vault/kek/password/v1";

/// A new salt for a password slot.
pub fn new_salt(source: &mut dyn Random) -> [u8; SALT_BYTES] {
    random(source)
}

/// The key-encryption key of a password slot: HKDF-SHA256 of the 64-byte `export_key` with the
/// slot's `salt` (16 to 64 bytes). Wiped from memory when dropped. Internal to the slot's wrap,
/// never handed out, so the key serves no other purpose.
pub(crate) fn kek(
    export_key: &[u8],
    salt: &[u8],
) -> Result<Zeroizing<[u8; KEY_BYTES]>, VaultError> {
    if export_key.len() != EXPORT_KEY_BYTES {
        return Err(VaultError::invalid("an OPAQUE export key has 64 bytes"));
    }
    if !SALT_RANGE.contains(&salt.len()) {
        return Err(VaultError::invalid("salt must be 16 to 64 bytes"));
    }
    Ok(hkdf(export_key, Some(salt), INFO))
}
