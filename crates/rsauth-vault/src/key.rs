//! The data key, its key id, the one AEAD (XChaCha20-Poly1305 with a random 24-byte nonce), and
//! HKDF-SHA256.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::encoding::{decode_exact, encode};
use crate::error::VaultError;
use crate::{Random, random};

pub const KEY_BYTES: usize = 32;
pub const NONCE_BYTES: usize = 24;
pub const TAG_BYTES: usize = 16;
pub const KID_BYTES: usize = 16;

/// A 256-bit key, wiped from memory when dropped. Equality runs in constant time.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DataKey([u8; KEY_BYTES]);

impl PartialEq for DataKey {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl Eq for DataKey {}

impl DataKey {
    pub fn new(bytes: [u8; KEY_BYTES]) -> Self {
        Self(bytes)
    }

    pub fn generate(source: &mut dyn Random) -> Self {
        Self(random(source))
    }

    pub fn bytes(&self) -> &[u8; KEY_BYTES] {
        &self.0
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(&self.0.into())
    }

    /// Encrypts `message` under a fresh random nonce; returns the nonce and the ciphertext with
    /// its tag. Fails with `Invalid` only for a message beyond 256 GiB.
    pub fn seal(
        &self,
        source: &mut dyn Random,
        message: &[u8],
        aad: &[u8],
    ) -> Result<([u8; NONCE_BYTES], Vec<u8>), VaultError> {
        let nonce: [u8; NONCE_BYTES] = random(source);
        let sealed = self
            .cipher()
            .encrypt(&XNonce::from(nonce), Payload { msg: message, aad })
            .map_err(|_| VaultError::invalid("the message is too long to encrypt"))?;
        Ok((nonce, sealed))
    }

    /// Decrypts and authenticates; any change to the nonce, ciphertext, or `aad` is `Damaged`.
    pub fn open(
        &self,
        nonce: &[u8; NONCE_BYTES],
        sealed: &[u8],
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        self.cipher()
            .decrypt(&XNonce::from(*nonce), Payload { msg: sealed, aad })
            .map(Zeroizing::new)
            .map_err(|_| VaultError::Damaged)
    }
}

impl std::fmt::Debug for DataKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("DataKey(..)")
    }
}

/// The key id of a data key: 16 random bytes, base64url on the wire.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Kid([u8; KID_BYTES]);

impl Kid {
    pub fn new(bytes: [u8; KID_BYTES]) -> Self {
        Self(bytes)
    }

    pub fn generate(source: &mut dyn Random) -> Self {
        Self(random(source))
    }

    pub fn bytes(&self) -> &[u8; KID_BYTES] {
        &self.0
    }

    pub fn parse(text: &str) -> Result<Self, VaultError> {
        decode_exact::<KID_BYTES>(text, "kid").map(Self)
    }
}

impl std::fmt::Display for Kid {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&encode(&self.0))
    }
}

/// `HKDF-SHA256(ikm, salt, info)`, 32 bytes.
pub(crate) fn hkdf(ikm: &[u8], salt: Option<&[u8]>, info: &str) -> Zeroizing<[u8; KEY_BYTES]> {
    let mut out = Zeroizing::new([0u8; KEY_BYTES]);
    Hkdf::<Sha256>::new(salt, ikm)
        .expand(info.as_bytes(), out.as_mut())
        // 32 bytes is far below HKDF-SHA256's limit of 8160.
        .unwrap_or_default();
    out
}
