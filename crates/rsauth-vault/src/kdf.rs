//! Passphrase slots: Argon2id (RFC 9106) of the Unicode NFC passphrase with a random salt. The
//! parameters travel with the slot, so they can grow later; clients and the server refuse values
//! outside fixed bounds, so a server cannot make a client hang or run out of memory.

use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::encoding::{decode, encode};
use crate::error::VaultError;
use crate::key::KEY_BYTES;
use crate::{Random, random};

/// The only algorithm.
pub const ALGORITHM: &str = "argon2id";
/// Default memory in KiB: 64 MiB.
pub const MEMORY: u32 = 64 * 1024;
/// Default passes: about one second in a laptop browser with the default memory.
pub const PASSES: u32 = 10;
/// Default lanes: WebAssembly in the browser has one thread.
pub const LANES: u32 = 1;
/// Least memory accepted, in KiB (OWASP's 19 MiB minimum).
pub const MIN_MEMORY: u32 = 19 * 1024;
/// Most memory accepted, in KiB (128 MiB, which phones still handle).
pub const MAX_MEMORY: u32 = 128 * 1024;
/// Most passes accepted: with the most memory, about six times the default work.
pub const MAX_PASSES: u32 = 16;
pub const MAX_LANES: u32 = 4;
/// Size of a new salt.
pub const SALT_BYTES: usize = 16;
/// Shortest and longest salt accepted.
pub const SALT_RANGE: std::ops::RangeInclusive<usize> = 16..=64;
/// Shortest passphrase, in characters.
pub const MIN_PASSPHRASE: usize = 12;

/// Argon2id parameters and salt, as the vault stores them (`kdf` of a passphrase slot).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KdfParams {
    pub alg: String,
    /// Memory in KiB.
    pub m: u32,
    /// Passes.
    pub t: u32,
    /// Lanes.
    pub p: u32,
    /// base64url.
    pub salt: String,
}

impl KdfParams {
    /// The defaults with a fresh salt.
    pub fn generate(source: &mut dyn Random) -> Self {
        Self {
            alg: ALGORITHM.to_owned(),
            m: MEMORY,
            t: PASSES,
            p: LANES,
            salt: encode(&random::<SALT_BYTES>(source)),
        }
    }

    /// Checks the algorithm, the bounds, and the salt; returns the decoded salt.
    pub fn check(&self) -> Result<Vec<u8>, VaultError> {
        if self.alg != ALGORITHM {
            return Err(VaultError::invalid(format!("kdf.alg must be {ALGORITHM}")));
        }
        if !(MIN_MEMORY..=MAX_MEMORY).contains(&self.m) {
            return Err(VaultError::invalid(format!(
                "kdf.m must be {MIN_MEMORY} to {MAX_MEMORY} KiB"
            )));
        }
        if !(1..=MAX_PASSES).contains(&self.t) {
            return Err(VaultError::invalid(format!(
                "kdf.t must be 1 to {MAX_PASSES}"
            )));
        }
        if !(1..=MAX_LANES).contains(&self.p) {
            return Err(VaultError::invalid(format!(
                "kdf.p must be 1 to {MAX_LANES}"
            )));
        }
        let salt = decode(&self.salt, "kdf.salt")?;
        if !SALT_RANGE.contains(&salt.len()) {
            return Err(VaultError::invalid("kdf.salt must be 16 to 64 bytes"));
        }
        Ok(salt)
    }

    /// The parameters as framed fields: `alg`, `m`, `t`, `p` (4 bytes each), the raw salt.
    pub(crate) fn fields(&self) -> Result<[Vec<u8>; 5], VaultError> {
        let salt = self.check()?;
        Ok([
            self.alg.as_bytes().to_vec(),
            self.m.to_be_bytes().to_vec(),
            self.t.to_be_bytes().to_vec(),
            self.p.to_be_bytes().to_vec(),
            salt,
        ])
    }

    /// Argon2id of `passphrase` after Unicode NFC normalization, 32 bytes.
    pub fn derive(&self, passphrase: &str) -> Result<Zeroizing<[u8; KEY_BYTES]>, VaultError> {
        let salt = self.check()?;
        let params = Params::new(self.m, self.t, self.p, Some(KEY_BYTES))
            .map_err(|error| VaultError::invalid(format!("kdf: {error}")))?;
        let normalized = Zeroizing::new(passphrase.nfc().collect::<String>());
        let mut out = Zeroizing::new([0u8; KEY_BYTES]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(normalized.as_bytes(), &salt, out.as_mut())
            .map_err(|error| VaultError::invalid(format!("kdf: {error}")))?;
        Ok(out)
    }
}

/// Refuses passphrases shorter than [`MIN_PASSPHRASE`] characters.
pub fn check_passphrase(passphrase: &str) -> Result<(), VaultError> {
    if passphrase.nfc().count() < MIN_PASSPHRASE {
        return Err(VaultError::WeakPassphrase(MIN_PASSPHRASE));
    }
    Ok(())
}
