//! `ShaDigest`: SHA-256 for the vault's proof of key possession (`Digest` port).

use rsauth_core::Digest;
use sha2::{Digest as _, Sha256};

/// SHA-256 from RustCrypto's `sha2`.
#[derive(Clone, Copy, Debug, Default)]
pub struct ShaDigest;

impl Digest for ShaDigest {
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        Sha256::digest(data).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_fips_180_vector() {
        let digest = ShaDigest.sha256(b"abc");
        assert_eq!(
            digest[..4],
            [0xba, 0x78, 0x16, 0xbf],
            "SHA-256(\"abc\") starts with ba7816bf"
        );
        assert_eq!(digest[28..], [0xf2, 0x00, 0x15, 0xad]);
    }
}
