//! Implementation of the `KeyedHasher` port: HMAC-SHA256.

use hmac::{Hmac, KeyInit as _, Mac as _};
use rsauth_core::{KeyedHasher, TokenHash};
use sha2::Sha256;

/// HMAC-SHA256 (RFC 2104), keyed by the server secret the core passes in. Email sign-in stores
/// codes and link tokens only as these hashes, so a copy of the database without the secret
/// does not let anyone recover a code by trying every one.
#[derive(Clone, Copy, Debug, Default)]
pub struct HmacHasher;

impl KeyedHasher for HmacHasher {
    fn hash(&self, key: &[u8], message: &str) -> TokenHash {
        // HMAC accepts keys of any length (long keys are hashed first), so this cannot fail.
        let mut mac = <Hmac<Sha256>>::new_from_slice(key).expect("HMAC takes keys of any length");
        mac.update(message.as_bytes());
        TokenHash::new(mac.finalize().into_bytes().into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(hash: &TokenHash) -> String {
        hash.as_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    #[test]
    fn matches_the_rfc_4231_vectors() {
        // Test case 2.
        assert_eq!(
            hex(&HmacHasher.hash(b"Jefe", "what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Test case 6: a key longer than the block size.
        assert_eq!(
            hex(&HmacHasher.hash(
                &[0xaa; 131],
                "Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn depends_on_key_and_message() {
        let one = HmacHasher.hash(b"key-one", "message");
        assert_ne!(one, HmacHasher.hash(b"key-two", "message"));
        assert_ne!(one, HmacHasher.hash(b"key-one", "massage"));
        assert_eq!(one, HmacHasher.hash(b"key-one", "message"));
    }
}
