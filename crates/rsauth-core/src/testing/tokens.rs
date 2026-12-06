//! `FakeTokens`: predictable tokens (`token-1`, `token-2`, ...) with a deterministic hash, which
//! also stands in for the vault's SHA-256 ([`Digest`]).

use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::ports::{Digest, KeyedHasher, MfaCrypto, TokenIssuer};
use crate::values::{SessionToken, TokenHash};

#[derive(Debug, Default)]
pub struct FakeTokens {
    issued: AtomicU64,
    /// Random draws of the fake MFA crypto, counted apart so token numbers stay as they are.
    drawn: AtomicU64,
}

impl FakeTokens {
    /// How many tokens were issued. `AuthService::new` issues one for the dummy password, and
    /// before it one more as the generated setup token when none is configured (so that token is
    /// `token-1`).
    pub fn issued(&self) -> u64 {
        self.issued.load(Ordering::SeqCst)
    }
}

impl TokenIssuer for FakeTokens {
    fn issue(&self) -> (SessionToken, TokenHash) {
        let number = self.issued.fetch_add(1, Ordering::SeqCst) + 1;
        let token = format!("token-{number}");
        let hash = TokenIssuer::hash(self, &token);
        (SessionToken::new(token), hash)
    }

    /// Four seeded SipHash runs (fixed keys, so stable within a build) fill the 32 bytes.
    fn hash(&self, token: &str) -> TokenHash {
        let mut bytes = [0u8; TokenHash::LEN];
        for (seed, chunk) in bytes.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            let mut hasher = DefaultHasher::new();
            seed.hash(&mut hasher);
            token.hash(&mut hasher);
            *chunk = hasher.finish().to_le_bytes();
        }
        TokenHash::new(bytes)
    }
}

/// Not a MAC: the key and the message, hashed like a token. Distinct keys give distinct hashes,
/// which is all the tests of secret rotation need.
impl KeyedHasher for FakeTokens {
    fn hash(&self, key: &[u8], message: &str) -> TokenHash {
        let key: String = key.iter().map(|byte| format!("{byte:02x}")).collect();
        TokenIssuer::hash(self, &format!("{key}|{message}"))
    }
}

/// Not SHA-256: four seeded SipHash runs over the bytes, deterministic within a build.
impl Digest for FakeTokens {
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        let mut bytes = [0u8; 32];
        for (seed, chunk) in bytes.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            let mut hasher = DefaultHasher::new();
            ("digest", seed).hash(&mut hasher);
            data.hash(&mut hasher);
            *chunk = hasher.finish().to_le_bytes();
        }
        bytes
    }
}

impl FakeTokens {
    /// Four seeded SipHash runs over `parts`, deterministic within a build.
    fn mix(&self, parts: &[&[u8]]) -> [u8; 32] {
        let mut bytes = [0u8; 32];
        for (seed, chunk) in bytes.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            let mut hasher = DefaultHasher::new();
            ("mfa", seed).hash(&mut hasher);
            parts.hash(&mut hasher);
            *chunk = hasher.finish().to_le_bytes();
        }
        bytes
    }
}

/// Not encryption: the plaintext in the clear after a tag over key, associated data, and
/// plaintext, so a wrong key or other associated data fails to open, as with the real cipher.
/// The MACs are seeded SipHash runs, except `hmac_sha1`, which is real HMAC-SHA1 so the TOTP
/// codes the tests compute are those of RFC 6238.
impl MfaCrypto for FakeTokens {
    fn seal(&self, key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
        let mut sealed = self.mix(&[b"seal", key, aad, plaintext]).to_vec();
        sealed.extend_from_slice(plaintext);
        sealed
    }

    fn open(&self, key: &[u8; 32], sealed: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
        let (tag, plaintext) = sealed.split_at_checked(32)?;
        (tag == self.mix(&[b"seal", key, aad, plaintext])).then(|| plaintext.to_vec())
    }

    fn hmac_sha1(&self, key: &[u8], message: &[u8]) -> [u8; 20] {
        sha1::hmac(key, message)
    }

    fn hmac_sha256(&self, key: &[u8], message: &[u8]) -> [u8; 32] {
        self.mix(&[b"hmac", key, message])
    }

    fn random(&self) -> [u8; 32] {
        let number = self.drawn.fetch_add(1, Ordering::SeqCst) + 1;
        self.mix(&[b"random", &number.to_le_bytes()])
    }
}

/// A small SHA-1 and HMAC-SHA1 (RFC 3174, RFC 2104) for the fake, so the core tests check real
/// TOTP codes without a hashing crate (the core takes none, `make boundaries`).
mod sha1 {
    pub(crate) fn hmac(key: &[u8], message: &[u8]) -> [u8; 20] {
        let mut block = [0u8; 64];
        if key.len() > 64 {
            block[..20].copy_from_slice(&digest(key));
        } else {
            block[..key.len()].copy_from_slice(key);
        }
        let mut inner: Vec<u8> = block.iter().map(|byte| byte ^ 0x36).collect();
        inner.extend_from_slice(message);
        let mut outer: Vec<u8> = block.iter().map(|byte| byte ^ 0x5c).collect();
        outer.extend_from_slice(&digest(&inner));
        digest(&outer)
    }

    fn digest(data: &[u8]) -> [u8; 20] {
        let mut state: [u32; 5] = [
            0x6745_2301,
            0xEFCD_AB89,
            0x98BA_DCFE,
            0x1032_5476,
            0xC3D2_E1F0,
        ];
        let mut message = data.to_vec();
        let bits = (data.len() as u64).wrapping_mul(8);
        message.push(0x80);
        while message.len() % 64 != 56 {
            message.push(0);
        }
        message.extend_from_slice(&bits.to_be_bytes());
        for block in message.chunks_exact(64) {
            let mut words = [0u32; 80];
            for (index, word) in block.chunks_exact(4).enumerate() {
                words[index] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
            }
            for index in 16..80 {
                words[index] =
                    (words[index - 3] ^ words[index - 8] ^ words[index - 14] ^ words[index - 16])
                        .rotate_left(1);
            }
            let [mut a, mut b, mut c, mut d, mut e] = state;
            for (index, word) in words.iter().enumerate() {
                let (f, k) = match index {
                    0..=19 => ((b & c) | (!b & d), 0x5A82_7999),
                    20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                    40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                    _ => (b ^ c ^ d, 0xCA62_C1D6),
                };
                let next = a
                    .rotate_left(5)
                    .wrapping_add(f)
                    .wrapping_add(e)
                    .wrapping_add(k)
                    .wrapping_add(*word);
                e = d;
                d = c;
                c = b.rotate_left(30);
                b = a;
                a = next;
            }
            for (slot, value) in state.iter_mut().zip([a, b, c, d, e]) {
                *slot = slot.wrapping_add(value);
            }
        }
        let mut out = [0u8; 20];
        for (chunk, word) in out.chunks_exact_mut(4).zip(state) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issues_numbered_tokens_with_stable_hashes() {
        let tokens = FakeTokens::default();
        let (first, first_hash) = tokens.issue();
        let (second, second_hash) = tokens.issue();
        assert_eq!(first.expose(), "token-1");
        assert_eq!(second.expose(), "token-2");
        assert_eq!(TokenIssuer::hash(&tokens, "token-1"), first_hash);
        assert_ne!(first_hash, second_hash);
        assert_eq!(tokens.issued(), 2);
    }

    #[test]
    fn hmac_sha1_matches_rfc_2202() {
        let tokens = FakeTokens::default();
        let mac = MfaCrypto::hmac_sha1(&tokens, &[0x0b; 20], b"Hi There");
        let hex: String = mac.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(hex, "b617318655057264e28bc0b6fb378c8ef146be00");
        let mac = MfaCrypto::hmac_sha1(&tokens, b"Jefe", b"what do ya want for nothing?");
        let hex: String = mac.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(hex, "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
    }

    #[test]
    fn fake_seal_binds_key_and_data() {
        let tokens = FakeTokens::default();
        let sealed = tokens.seal(&[1; 32], b"secret", b"aad");
        assert_eq!(
            tokens.open(&[1; 32], &sealed, b"aad").as_deref(),
            Some(&b"secret"[..])
        );
        assert!(tokens.open(&[2; 32], &sealed, b"aad").is_none());
        assert!(tokens.open(&[1; 32], &sealed, b"other").is_none());
    }

    #[test]
    fn keyed_hashes_depend_on_the_key() {
        let tokens = FakeTokens::default();
        let one = KeyedHasher::hash(&tokens, b"one", "message");
        assert_eq!(one, KeyedHasher::hash(&tokens, b"one", "message"));
        assert_ne!(one, KeyedHasher::hash(&tokens, b"two", "message"));
        assert_ne!(one, TokenIssuer::hash(&tokens, "message"));
    }
}
