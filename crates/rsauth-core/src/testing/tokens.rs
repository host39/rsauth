//! `FakeTokens`: predictable tokens (`token-1`, `token-2`, ...) with a deterministic hash, which
//! also stands in for the vault's SHA-256 ([`Digest`]).

use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::ports::{Digest, KeyedHasher, TokenIssuer};
use crate::values::{SessionToken, TokenHash};

#[derive(Debug, Default)]
pub struct FakeTokens {
    issued: AtomicU64,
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
    fn keyed_hashes_depend_on_the_key() {
        let tokens = FakeTokens::default();
        let one = KeyedHasher::hash(&tokens, b"one", "message");
        assert_eq!(one, KeyedHasher::hash(&tokens, b"one", "message"));
        assert_ne!(one, KeyedHasher::hash(&tokens, b"two", "message"));
        assert_ne!(one, TokenIssuer::hash(&tokens, "message"));
    }
}
