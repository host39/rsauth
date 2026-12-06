//! Recovery keys: 32 random bytes and a 2-byte checksum (the start of their SHA-256), written in
//! Crockford base32 in groups of five. Case, spaces, and dashes do not matter; `I` and `L` read
//! as `1`, `O` as `0`. A typo is reported before any decryption is tried.

use data_encoding::{Encoding, Specification};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::VaultError;
use crate::key::KEY_BYTES;
use crate::{Random, random};

const CHECKSUM: usize = 2;
const GROUP: usize = 5;

fn alphabet() -> Encoding {
    let mut spec = Specification::new();
    spec.symbols.push_str("0123456789ABCDEFGHJKMNPQRSTVWXYZ");
    spec.translate.from.push_str("abcdefghjkmnpqrstvwxyzIiLlOo");
    spec.translate.to.push_str("ABCDEFGHJKMNPQRSTVWXYZ111100");
    spec.ignore.push_str("- \t\r\n");
    spec.check_trailing_bits = true;
    spec.encoding()
        .expect("the Crockford alphabet is a valid specification")
}

fn checksum(key: &[u8]) -> [u8; CHECKSUM] {
    let digest = Sha256::digest(key);
    [digest[0], digest[1]]
}

/// A recovery key, wiped from memory when dropped.
#[derive(Clone, Eq, PartialEq, Zeroize, ZeroizeOnDrop)]
pub struct RecoveryKey([u8; KEY_BYTES]);

impl RecoveryKey {
    pub fn new(bytes: [u8; KEY_BYTES]) -> Self {
        Self(bytes)
    }

    pub fn generate(source: &mut dyn Random) -> Self {
        Self(random(source))
    }

    pub fn bytes(&self) -> &[u8; KEY_BYTES] {
        &self.0
    }

    /// The key as the user writes it down: `XXXXX-XXXXX-...` (11 groups).
    pub fn format(&self) -> String {
        let mut bytes = Zeroizing::new(Vec::with_capacity(KEY_BYTES + CHECKSUM));
        bytes.extend_from_slice(&self.0);
        bytes.extend_from_slice(&checksum(&self.0));
        let text = Zeroizing::new(alphabet().encode(&bytes));
        text.as_bytes()
            .chunks(GROUP)
            .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
            .collect::<Vec<_>>()
            .join("-")
    }

    /// Reads a typed key. A wrong checksum or length is [`VaultError::RecoveryTypo`].
    pub fn parse(text: &str) -> Result<Self, VaultError> {
        let bytes = Zeroizing::new(
            alphabet()
                .decode(text.trim().as_bytes())
                .map_err(|_| VaultError::RecoveryTypo)?,
        );
        if bytes.len() != KEY_BYTES + CHECKSUM {
            return Err(VaultError::RecoveryTypo);
        }
        let (key, sum) = bytes.split_at(KEY_BYTES);
        if sum != checksum(key) {
            return Err(VaultError::RecoveryTypo);
        }
        let mut out = [0u8; KEY_BYTES];
        out.copy_from_slice(key);
        Ok(Self(out))
    }
}

impl std::fmt::Debug for RecoveryKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("RecoveryKey(..)")
    }
}
