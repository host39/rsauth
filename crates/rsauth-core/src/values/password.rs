//! `Password`: the password policy, which the OPAQUE client applies before it registers a
//! password (the server never sees the password).

use std::fmt;

use crate::error::{AuthError, AuthResult};

/// A plaintext password. `Debug` prints `***`; there is no `Display`, so it cannot end up in a
/// log line or an error message by accident.
///
/// [`Password::new`] applies the password policy (12 to 256 bytes) and is for passwords being
/// set. Sign-in skips it, so accounts keep working if the policy tightens later.
#[derive(Clone)]
pub struct Password(String);

impl Password {
    pub const MIN_BYTES: usize = 12;
    pub const MAX_BYTES: usize = 256;

    /// A new password that must meet the policy.
    pub fn new(value: String) -> AuthResult<Self> {
        Self::check(&value)?;
        Ok(Self(value))
    }

    /// Applies the policy without copying the password, so a caller that holds it in zeroized
    /// memory keeps it there.
    pub fn check(value: &str) -> AuthResult<()> {
        if value.len() < Self::MIN_BYTES {
            return Err(AuthError::validation(
                "password",
                "Password must be at least 12 characters long.",
            ));
        }
        if value.len() > Self::MAX_BYTES {
            return Err(AuthError::validation(
                "password",
                "Password must be at most 256 bytes long.",
            ));
        }
        Ok(())
    }

    /// The plaintext, for the OPAQUE client only.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Password {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Password(***)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_the_policy_in_bytes() {
        assert!(Password::new("a".repeat(12)).is_ok());
        assert!(Password::new("a".repeat(256)).is_ok());
        let short = Password::new("a".repeat(11)).expect_err("too short");
        assert_eq!(
            short.to_string(),
            "Password must be at least 12 characters long."
        );
        assert!(matches!(short, AuthError::Validation { field, .. } if field == "password"));
        let long = Password::new("a".repeat(257)).expect_err("too long");
        assert_eq!(long.to_string(), "Password must be at most 256 bytes long.");
        // Four characters but sixteen bytes: the policy counts bytes.
        assert!(Password::new("😀😀😀😀".to_owned()).is_ok());
    }

    #[test]
    fn debug_is_redacted() {
        let password = Password::new("correct horse battery".to_owned()).expect("valid");
        assert_eq!(format!("{password:?}"), "Password(***)");
    }
}
