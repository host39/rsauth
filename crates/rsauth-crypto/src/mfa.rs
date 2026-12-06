//! Implementation of the `MfaCrypto` port: the cipher and MACs of two-factor authentication.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac as _};
use rsauth_core::MfaCrypto;
use sha1::Sha1;
use sha2::Sha256;

/// Length of the random nonce that starts every sealed secret.
const NONCE_BYTES: usize = 24;

/// XChaCha20-Poly1305 with a random 24-byte nonce (stored in front of the ciphertext) for
/// authenticator secrets, HMAC-SHA1 for TOTP codes (RFC 6238), HMAC-SHA256 for recovery codes,
/// and the operating system's random number generator. The core passes the keys in
/// (`AUTH_MFA_KEY` and, during a rotation, `AUTH_MFA_KEY_PREVIOUS`).
#[derive(Clone, Copy, Debug, Default)]
pub struct MfaCipher;

impl MfaCrypto for MfaCipher {
    fn seal(&self, key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
        let mut nonce = [0u8; NONCE_BYTES];
        getrandom::fill(&mut nonce).expect("the OS random number generator is available");
        let ciphertext = XChaCha20Poly1305::new(key.into())
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            // Encryption only fails for messages beyond 256 GiB.
            .expect("a secret encrypts");
        let mut sealed = nonce.to_vec();
        sealed.extend_from_slice(&ciphertext);
        sealed
    }

    fn open(&self, key: &[u8; 32], sealed: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
        let (nonce, ciphertext) = sealed.split_first_chunk::<NONCE_BYTES>()?;
        XChaCha20Poly1305::new(key.into())
            .decrypt(
                &XNonce::from(*nonce),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .ok()
    }

    fn hmac_sha1(&self, key: &[u8], message: &[u8]) -> [u8; 20] {
        // HMAC accepts keys of any length (long keys are hashed first), so this cannot fail.
        let mut mac = <Hmac<Sha1>>::new_from_slice(key).expect("HMAC takes keys of any length");
        mac.update(message);
        mac.finalize().into_bytes().into()
    }

    fn hmac_sha256(&self, key: &[u8], message: &[u8]) -> [u8; 32] {
        let mut mac = <Hmac<Sha256>>::new_from_slice(key).expect("HMAC takes keys of any length");
        mac.update(message);
        mac.finalize().into_bytes().into()
    }

    fn random(&self) -> [u8; 32] {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).expect("the OS random number generator is available");
        bytes
    }
}

#[cfg(test)]
mod tests {
    use chrono::DateTime;
    use rsauth_core::totp;

    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn totp_matches_the_rfc_6238_sha1_vectors() {
        // Appendix B with the SHA-1 seed; six-digit codes are the last six of the RFC's eight.
        let secret = b"12345678901234567890";
        for (time, expected) in [
            (59, "287082"),
            (1_111_111_109, "081804"),
            (1_111_111_111, "050471"),
            (1_234_567_890, "005924"),
            (2_000_000_000, "279037"),
            (20_000_000_000, "353130"),
        ] {
            let now = DateTime::from_timestamp(time, 0).expect("valid time");
            let code = totp::code(&MfaCipher, secret, totp::step(now));
            assert_eq!(totp::format(code), expected, "T = {time}");
        }
    }

    #[test]
    fn hmac_sha1_matches_rfc_2202() {
        assert_eq!(
            hex(&MfaCipher.hmac_sha1(b"Jefe", b"what do ya want for nothing?")),
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
        );
    }

    #[test]
    fn hmac_sha256_matches_rfc_4231() {
        assert_eq!(
            hex(&MfaCipher.hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn sealed_secrets_open_with_their_key_and_data_only() {
        let current = [7u8; 32];
        let previous = [9u8; 32];
        let sealed = MfaCipher.seal(&current, b"twenty secret bytes!", b"account-1");
        assert_eq!(sealed.len(), NONCE_BYTES + 20 + 16);
        assert_eq!(
            MfaCipher.open(&current, &sealed, b"account-1").as_deref(),
            Some(&b"twenty secret bytes!"[..])
        );
        // Another key, another account, or a changed byte fails.
        assert!(MfaCipher.open(&previous, &sealed, b"account-1").is_none());
        assert!(MfaCipher.open(&current, &sealed, b"account-2").is_none());
        let mut damaged = sealed.clone();
        damaged[NONCE_BYTES] ^= 1;
        assert!(MfaCipher.open(&current, &damaged, b"account-1").is_none());
        assert!(
            MfaCipher
                .open(&current, &sealed[..10], b"account-1")
                .is_none()
        );
        // Every seal uses a fresh nonce.
        assert_ne!(
            sealed,
            MfaCipher.seal(&current, b"twenty secret bytes!", b"account-1")
        );
    }

    #[test]
    fn a_rotation_opens_with_the_previous_key_and_seals_with_the_current_one() {
        let previous = [1u8; 32];
        let current = [2u8; 32];
        let old = MfaCipher.seal(&previous, b"secret", b"account");
        // The core tries the current key first, then the previous one.
        let opened = [current, previous]
            .iter()
            .find_map(|key| MfaCipher.open(key, &old, b"account"))
            .expect("the previous key opens it");
        let resealed = MfaCipher.seal(&current, &opened, b"account");
        assert!(MfaCipher.open(&previous, &resealed, b"account").is_none());
        assert_eq!(
            MfaCipher.open(&current, &resealed, b"account").as_deref(),
            Some(&b"secret"[..])
        );
    }

    #[test]
    fn random_bytes_differ() {
        assert_ne!(MfaCipher.random(), MfaCipher.random());
    }
}
