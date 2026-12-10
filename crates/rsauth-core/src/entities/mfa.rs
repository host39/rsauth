//! Two-factor authentication (ADR-008): the stored authenticator ([`TotpFactor`]), the challenge
//! of a sign-in's second step ([`MfaChallenge`]), what an account has enrolled ([`Factors`]),
//! and the recovery code format.

use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};

use crate::entities::challenge::CODE_ALPHABET;
use crate::error::AuthError;
use crate::values::{AuthMethod, FactorKind, TokenHash, UserId};

/// Characters in a recovery code (50 bits).
pub const RECOVERY_CHARS: usize = 10;
/// Recovery codes a generation makes.
pub const RECOVERY_CODES: usize = 10;

/// An account's authenticator app. Only a confirmed one is a factor. `Debug` hides the secret.
#[derive(Clone, Eq, PartialEq)]
pub struct TotpFactor {
    pub user_id: UserId,
    /// The secret sealed by `MfaCrypto::seal` under the MFA key (nonce, then ciphertext).
    pub secret: Vec<u8>,
    /// The newest time step accepted; a code of this step or an older one is refused.
    pub last_step: i64,
    pub created_at: DateTime<Utc>,
    /// Set when a code confirmed the enrollment.
    pub confirmed_at: Option<DateTime<Utc>>,
}

impl fmt::Debug for TotpFactor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TotpFactor")
            .field("user_id", &self.user_id)
            .field("secret", &"***")
            .field("last_step", &self.last_step)
            .field("created_at", &self.created_at)
            .field("confirmed_at", &self.confirmed_at)
            .finish()
    }
}

/// What a sign-in challenge allows.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum MfaPurpose {
    /// The second factor of an account that has one (`verify`).
    Verify,
    /// Enrolling an authenticator, for a role that requires one (`enroll`).
    Enroll,
}

impl MfaPurpose {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Verify => "verify",
            Self::Enroll => "enroll",
        }
    }
}

impl fmt::Display for MfaPurpose {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for MfaPurpose {
    type Err = AuthError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "verify" => Ok(Self::Verify),
            "enroll" => Ok(Self::Enroll),
            _ => Err(AuthError::validation(
                "purpose",
                "Purpose must be verify or enroll.",
            )),
        }
    }
}

/// The stored challenge of a sign-in's second step. Only the token's hash is kept.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MfaChallenge {
    pub token_hash: TokenHash,
    pub user_id: UserId,
    pub purpose: MfaPurpose,
    /// The first factor the sign-in used (`password` or `email`).
    pub method: AuthMethod,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl MfaChallenge {
    /// Whether the challenge still works at `now`.
    pub fn is_open(&self, now: DateTime<Utc>) -> bool {
        now < self.expires_at
    }
}

/// What an account has enrolled.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Factors {
    /// A confirmed authenticator app.
    pub totp: bool,
    /// Unused recovery codes.
    pub recovery_codes: u32,
    /// Registered security keys and passkeys (ADR-009).
    pub passkeys: u32,
}

impl Factors {
    /// Whether the account has a primary factor (an authenticator app or a security key).
    pub fn any(&self) -> bool {
        self.totp || self.passkeys > 0
    }

    /// How many primary factors the account has (the authenticator counts once, each key once).
    pub fn primary(&self) -> u32 {
        u32::from(self.totp).saturating_add(self.passkeys)
    }

    /// How many primary factors the account can use now: [`Factors::primary`], with the
    /// security keys only while `keys` (security keys are on). A stored key that cannot be used
    /// still forces the second step (fail closed) but never counts as the factor that stays.
    pub fn usable(&self, keys: bool) -> u32 {
        let passkeys = if keys { self.passkeys } else { 0 };
        u32::from(self.totp).saturating_add(passkeys)
    }

    /// The kinds the account can verify with, primary ones first. Recovery codes count only
    /// while a primary factor exists.
    pub fn kinds(&self) -> Vec<FactorKind> {
        let mut kinds = Vec::new();
        if self.totp {
            kinds.push(FactorKind::Totp);
        }
        if self.passkeys > 0 {
            kinds.push(FactorKind::WebAuthn);
        }
        if self.any() && self.recovery_codes > 0 {
            kinds.push(FactorKind::RecoveryCode);
        }
        kinds
    }
}

/// A recovery code from 32 random bytes: each of the first ten bytes picks a symbol of the
/// Crockford alphabet by its low five bits (uniform, as 256 is a multiple of 32).
pub fn recovery_code(random: &[u8; 32]) -> String {
    random
        .iter()
        .take(RECOVERY_CHARS)
        .map(|byte| char::from(CODE_ALPHABET[usize::from(byte & 31)]))
        .collect()
}

/// The code as it is shown once: `ABCDE-FGHJK`.
pub fn display_recovery(code: &str) -> String {
    let (head, tail) = code.split_at(code.len() / 2);
    format!("{head}-{tail}")
}

/// A typed recovery code in its stored form, or `None` when it cannot be one: letter case,
/// spaces, and hyphens are ignored, `O` reads as `0`, and `I` and `L` as `1`.
pub fn read_recovery(input: &str) -> Option<String> {
    if input.len() > 4 * RECOVERY_CHARS {
        return None;
    }
    let mut code = String::with_capacity(RECOVERY_CHARS);
    for char in input.chars() {
        let char = match char.to_ascii_uppercase() {
            ' ' | '-' => continue,
            'O' => '0',
            'I' | 'L' => '1',
            other => other,
        };
        if !char.is_ascii() || !CODE_ALPHABET.contains(&(char as u8)) {
            return None;
        }
        code.push(char);
    }
    (code.len() == RECOVERY_CHARS).then_some(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_codes_use_the_alphabet() {
        assert_eq!(recovery_code(&[255; 32]), "ZZZZZZZZZZ");
        assert_eq!(recovery_code(&[33; 32]), "1111111111");
        assert_eq!(display_recovery("ABCDEFGHJK"), "ABCDE-FGHJK");
    }

    #[test]
    fn reads_recovery_codes_leniently() {
        assert_eq!(read_recovery("abcde-fghjk").as_deref(), Some("ABCDEFGHJK"));
        assert_eq!(
            read_recovery(" ab cde fg hjk ").as_deref(),
            Some("ABCDEFGHJK")
        );
        assert_eq!(read_recovery("oOiIlL0011").as_deref(), Some("0011110011"));
        assert_eq!(read_recovery("ABCDEFGHJ"), None);
        assert_eq!(read_recovery("ABCDEFGHJKM"), None);
        assert_eq!(read_recovery("ABCDEFGHJU"), None);
        assert_eq!(read_recovery("123456"), None);
        assert_eq!(read_recovery(&"-".repeat(100)), None);
    }

    #[test]
    fn recovery_codes_count_only_with_a_primary_factor() {
        let none = Factors {
            totp: false,
            recovery_codes: 3,
            passkeys: 0,
        };
        assert!(none.kinds().is_empty());
        assert!(!none.any());
        let both = Factors {
            totp: true,
            recovery_codes: 3,
            passkeys: 0,
        };
        assert_eq!(both.kinds(), [FactorKind::Totp, FactorKind::RecoveryCode]);
        let used = Factors {
            totp: true,
            recovery_codes: 0,
            passkeys: 0,
        };
        assert_eq!(used.kinds(), [FactorKind::Totp]);
        let keys = Factors {
            totp: false,
            recovery_codes: 2,
            passkeys: 2,
        };
        assert!(keys.any());
        assert_eq!(keys.primary(), 2);
        assert_eq!(
            keys.kinds(),
            [FactorKind::WebAuthn, FactorKind::RecoveryCode]
        );
        let all = Factors { totp: true, ..keys };
        assert_eq!(all.primary(), 3);
        assert_eq!(
            all.kinds(),
            [
                FactorKind::Totp,
                FactorKind::WebAuthn,
                FactorKind::RecoveryCode
            ]
        );
    }

    #[test]
    fn purposes_round_trip_and_secrets_stay_hidden() {
        for purpose in [MfaPurpose::Verify, MfaPurpose::Enroll] {
            assert_eq!(
                purpose.as_str().parse::<MfaPurpose>().expect("known"),
                purpose
            );
        }
        assert!("other".parse::<MfaPurpose>().is_err());
        let factor = TotpFactor {
            user_id: UserId::generate(),
            secret: vec![7; 40],
            last_step: 0,
            created_at: DateTime::UNIX_EPOCH,
            confirmed_at: None,
        };
        assert!(format!("{factor:?}").contains("***"));
        assert!(!format!("{factor:?}").contains("7, 7"));
    }
}
