//! `SignupRequest`: what a pending account told the administrators about itself, with the hashes
//! of the two single-use tokens of the approval mail (ADR-014).

use std::fmt;

use chrono::{DateTime, Utc};

use crate::values::{AuthMethod, Email, TokenHash, UserId};

/// Longest note, in characters.
pub const MAX_NOTE_CHARS: usize = 1000;

/// A pending account's request for approval. One per account; a new one replaces it and its
/// tokens. `Debug` leaves out the address, the note, and the hashes.
#[derive(Clone, Eq, PartialEq)]
pub struct SignupRequest {
    pub user_id: UserId,
    /// The sign-in method the account was created with.
    pub method: AuthMethod,
    /// Where to tell the person about the decision.
    pub email: Option<Email>,
    /// Whether the sign-in method proved [`SignupRequest::email`] (email sign-in, or a verified
    /// address on the account); an address the person typed is not verified.
    pub verified: bool,
    /// Who the person is and why they want an account, at most [`MAX_NOTE_CHARS`] characters.
    pub note: Option<String>,
    pub approve_hash: TokenHash,
    pub reject_hash: TokenHash,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// When the approval links stop working.
    pub expires_at: DateTime<Utc>,
}

impl fmt::Debug for SignupRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SignupRequest")
            .field("user_id", &self.user_id)
            .field("method", &self.method)
            .field("verified", &self.verified)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// What an approval link decides.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum Verdict {
    /// The account may use the application.
    Approve,
    /// The account is deleted.
    Reject,
}

impl Verdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Approve => "approve",
            Self::Reject => "reject",
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}
