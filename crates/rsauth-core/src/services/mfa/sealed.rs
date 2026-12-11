//! The stored form of an authenticator secret (`auth.totp_factors.secret`, ADR-008, ADR-018):
//!
//! ```text
//! version (1 byte) || key id (8 bytes) || nonce and ciphertext of the MfaCrypto port
//! ```
//!
//! Version 1 is the port's XChaCha20-Poly1305. The key id is the first 8 bytes of
//! `HMAC-SHA256(key, "rsauth.mfa.key-id")`, so the server picks the key that sealed a secret
//! (`AUTH_MFA_KEY` or, during a rotation, `AUTH_MFA_KEY_PREVIOUS`) instead of trying each. The
//! associated data is the header and a label with the account id, so a secret moved to another
//! account, or a header changed, fails to open. An unknown version or key id is refused, never
//! guessed.

use crate::config::MfaConfig;
use crate::error::{AuthError, AuthResult};
use crate::ports::MfaCrypto;
use crate::values::{UserId, same};

/// The format of secrets sealed now.
pub(crate) const VERSION: u8 = 1;
/// Bytes of a key id.
pub(crate) const KEY_ID_BYTES: usize = 8;
const HEADER_BYTES: usize = 1 + KEY_ID_BYTES;
/// The label key ids are derived from.
const KEY_ID_LABEL: &[u8] = b"rsauth.mfa.key-id";

/// The key id of a server key.
pub(crate) fn key_id(crypto: &dyn MfaCrypto, key: &[u8; 32]) -> [u8; KEY_ID_BYTES] {
    let mac = crypto.hmac_sha256(key, KEY_ID_LABEL);
    let mut id = [0u8; KEY_ID_BYTES];
    id.copy_from_slice(&mac[..KEY_ID_BYTES]);
    id
}

/// Seals `secret` of `user` under the current key (`AUTH_MFA_KEY`).
pub(crate) fn seal(
    crypto: &dyn MfaCrypto,
    config: &MfaConfig,
    user: UserId,
    secret: &[u8],
) -> Vec<u8> {
    let key = config.key().bytes();
    let mut out = Vec::with_capacity(HEADER_BYTES + secret.len() + 48);
    out.push(VERSION);
    out.extend_from_slice(&key_id(crypto, key));
    let sealed = crypto.seal(key, secret, &aad(&out, user));
    out.extend_from_slice(&sealed);
    out
}

/// Opens what [`seal`] stored for `user`: the secret, and `true` when the previous key sealed
/// it (the caller then seals it again under the current one). Fails for an unknown version, a
/// key id of neither configured key, or a secret that does not open (logged with the account).
pub(crate) fn open(
    crypto: &dyn MfaCrypto,
    config: &MfaConfig,
    user: UserId,
    stored: &[u8],
) -> AuthResult<(Vec<u8>, bool)> {
    let Some((header, sealed)) = stored.split_at_checked(HEADER_BYTES) else {
        return Err(refused(user, "rsauth.mfa.secret-unreadable", "too short"));
    };
    if header[0] != VERSION {
        return Err(refused(
            user,
            "rsauth.mfa.secret-version-unknown",
            "an authenticator secret has an unknown format version",
        ));
    }
    let found = config
        .keys()
        .enumerate()
        .find(|(_, key)| same(&key_id(crypto, key.bytes()), &header[1..]));
    let Some((index, key)) = found else {
        return Err(refused(
            user,
            "rsauth.mfa.secret-key-unknown",
            "an authenticator secret was sealed with neither AUTH_MFA_KEY nor AUTH_MFA_KEY_PREVIOUS",
        ));
    };
    match crypto.open(key.bytes(), sealed, &aad(header, user)) {
        Some(secret) => Ok((secret, index > 0)),
        None => Err(refused(
            user,
            "rsauth.mfa.secret-unreadable",
            "an authenticator secret does not open with its key",
        )),
    }
}

/// The associated data: the header, then a label with the account id.
fn aad(header: &[u8], user: UserId) -> Vec<u8> {
    let mut out = header.to_vec();
    out.extend_from_slice(format!("rsauth/mfa/totp/v1:{user}").as_bytes());
    out
}

fn refused(user: UserId, key: &'static str, detail: &'static str) -> AuthError {
    tracing::error!(user_id = %user, "{key}");
    AuthError::internal(key, detail)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeTokens;

    const KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
    const OTHER: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI";
    const THIRD: &str = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM";

    fn config(key: &str, previous: Option<&str>) -> MfaConfig {
        let mut builder = MfaConfig::builder(key);
        if let Some(previous) = previous {
            builder = builder.previous_key(previous);
        }
        builder.build().expect("valid")
    }

    fn user() -> UserId {
        UserId::generate()
    }

    #[test]
    fn seals_with_a_version_and_key_id() {
        let crypto = FakeTokens::default();
        let config = config(KEY, None);
        let user = user();
        let stored = seal(&crypto, &config, user, b"secret");
        assert_eq!(stored[0], VERSION);
        assert_eq!(
            stored[1..HEADER_BYTES],
            key_id(&crypto, config.key().bytes())
        );
        let (secret, previous) = open(&crypto, &config, user, &stored).expect("opens");
        assert_eq!(secret, b"secret");
        assert!(!previous);
    }

    #[test]
    fn picks_the_previous_key_by_its_id() {
        let crypto = FakeTokens::default();
        let user = user();
        let stored = seal(&crypto, &config(OTHER, None), user, b"secret");
        let (secret, previous) =
            open(&crypto, &config(KEY, Some(OTHER)), user, &stored).expect("opens");
        assert_eq!(secret, b"secret");
        assert!(previous);
    }

    #[test]
    fn refuses_unknown_versions() {
        let crypto = FakeTokens::default();
        let config = config(KEY, None);
        let user = user();
        let mut stored = seal(&crypto, &config, user, b"secret");
        for version in [0, 2, 255] {
            stored[0] = version;
            let error = open(&crypto, &config, user, &stored).expect_err("refused");
            assert!(
                error
                    .to_string()
                    .contains("rsauth.mfa.secret-version-unknown"),
                "{error}"
            );
        }
    }

    #[test]
    fn refuses_unknown_key_ids() {
        let crypto = FakeTokens::default();
        let user = user();
        let stored = seal(&crypto, &config(THIRD, None), user, b"secret");
        let error = open(&crypto, &config(KEY, Some(OTHER)), user, &stored).expect_err("refused");
        assert!(
            error.to_string().contains("rsauth.mfa.secret-key-unknown"),
            "{error}"
        );
    }

    #[test]
    fn refuses_changes_other_accounts_and_short_values() {
        let crypto = FakeTokens::default();
        let config = config(KEY, None);
        let user = user();
        let stored = seal(&crypto, &config, user, b"secret");
        assert!(open(&crypto, &config, UserId::generate(), &stored).is_err());
        let mut damaged = stored.clone();
        let last = damaged.len() - 1;
        damaged[last] ^= 1;
        assert!(open(&crypto, &config, user, &damaged).is_err());
        assert!(open(&crypto, &config, user, &stored[..HEADER_BYTES - 1]).is_err());
        assert!(open(&crypto, &config, user, &[]).is_err());
    }
}
