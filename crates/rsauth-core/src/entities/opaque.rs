//! OPAQUE records and the server's states between the two round trips of a protocol run
//! (ADR-011). Every byte string here is opaque to the core: the OPAQUE port makes and reads it.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use chrono::{DateTime, Utc};

use crate::error::AuthError;
use crate::values::{TokenHash, UserId, Username};

/// An account's OPAQUE registration record: what the server keeps instead of a password hash.
/// It holds the client's public key and the envelope sealed under a key derived from the
/// password; nobody can open it without the password, and with the server setup kept out of
/// the database a copy of the record alone allows no offline guessing.
#[derive(Clone, Eq, PartialEq)]
pub struct OpaqueRecord {
    pub user_id: UserId,
    /// The protocol version and cipher suite the record was made with
    /// ([`crate::OpaqueServer::suite`]).
    pub suite: String,
    /// The server public key (base64url) of the setup the record was made under.
    pub server_key: String,
    /// The credential identifier the OPRF key derives from: random per registration.
    pub identifier: Vec<u8>,
    /// The serialized record (`ServerRegistration` in opaque-ke).
    pub record: Vec<u8>,
    pub created_at: DateTime<Utc>,
    pub changed_at: DateTime<Utc>,
}

impl fmt::Debug for OpaqueRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpaqueRecord")
            .field("user_id", &self.user_id)
            .field("suite", &self.suite)
            .field("server_key", &self.server_key)
            .field("identifier", &"***")
            .field("record", &"***")
            .field("created_at", &self.created_at)
            .field("changed_at", &self.changed_at)
            .finish()
    }
}

/// A record to store: a new account's, or one that replaces the account's record.
#[derive(Clone, Eq, PartialEq)]
pub struct NewRecord {
    pub suite: String,
    pub server_key: String,
    pub identifier: Vec<u8>,
    pub record: Vec<u8>,
    pub at: DateTime<Utc>,
}

impl fmt::Debug for NewRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NewRecord")
            .field("suite", &self.suite)
            .field("server_key", &self.server_key)
            .field("at", &self.at)
            .finish_non_exhaustive()
    }
}

/// What a protocol run started for: a sign-in, a new account, a password change, the first
/// password of an account an administrator invited or reset (an enrollment), the grant a
/// sign-in under the previous server setup hands out (a rekey grant, ADR-017), or the move of
/// the record to the current setup that such a grant starts (a rekey). The grant and the move
/// are separate purposes, so neither token is taken for the other.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum OpaquePurpose {
    Login,
    Register,
    Change,
    Enroll,
    RekeyGrant,
    Rekey,
}

impl OpaquePurpose {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::Register => "register",
            Self::Change => "change",
            Self::Enroll => "enroll",
            Self::RekeyGrant => "rekey-grant",
            Self::Rekey => "rekey",
        }
    }
}

impl fmt::Display for OpaquePurpose {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for OpaquePurpose {
    type Err = AuthError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "login" => Ok(Self::Login),
            "register" => Ok(Self::Register),
            "change" => Ok(Self::Change),
            "enroll" => Ok(Self::Enroll),
            "rekey-grant" => Ok(Self::RekeyGrant),
            "rekey" => Ok(Self::Rekey),
            _ => Err(AuthError::internal(
                "rsauth.opaque.purpose-unknown",
                format!("unknown OPAQUE state purpose {value:?}"),
            )),
        }
    }
}

/// The server's half of a protocol run between its two round trips, stored under the hash of
/// a random token that only the client holds, single use and short-lived, so any instance can
/// finish what another started.
#[derive(Clone, Eq, PartialEq)]
pub struct OpaqueState {
    pub token_hash: TokenHash,
    pub purpose: OpaquePurpose,
    /// The account: the one signing in (when it exists), changing its password, or enrolling.
    pub user_id: Option<UserId>,
    /// The username a sign-in or a new account runs for.
    pub username: Option<Username>,
    /// A sign-in's: the record's credential identifier (a replaced record supersedes it). A
    /// registration's (and a rekey grant's or a rekey's): the fresh identifier of the record to
    /// come.
    pub identifier: Option<Vec<u8>>,
    /// A rekey grant's and a rekey's: the credential identifier of the record the sign-in
    /// proved, which the move replaces only while the account still has it.
    pub proved: Option<Vec<u8>>,
    /// The serialized server login state (`ServerLogin` in opaque-ke), for a sign-in or a
    /// password change.
    pub state: Option<Vec<u8>>,
    /// The failures the sign-in's reservation saw, its own included (for the log).
    pub failures: u32,
    /// The lock this sign-in's reservation set when it reached the threshold, lifted again
    /// when it proves the password.
    pub locked_until: Option<DateTime<Utc>>,
    /// An enrollment's: the hash of the enrollment token it runs under, spent at the finish.
    pub enrollment: Option<TokenHash>,
    /// The client IP key the start counted a failure against (a sign-in or a password change),
    /// with the start of that failure window, so a proven password gives back exactly that
    /// slot. `None` when the client's IP was unknown.
    pub ip: Option<(IpAddr, DateTime<Utc>)>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl fmt::Debug for OpaqueState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpaqueState")
            .field("purpose", &self.purpose)
            .field("user_id", &self.user_id)
            .field("failures", &self.failures)
            .field("locked_until", &self.locked_until)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// An account's pending enrollment (ADR-011): a single-use token an administrator handed out
/// with a new account or a password reset, with which the user registers an OPAQUE password.
/// Only the token's hash is stored; a newer enrollment of the account replaces it.
#[derive(Clone, Eq, PartialEq)]
pub struct OpaqueEnrollment {
    pub user_id: UserId,
    pub token_hash: TokenHash,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl fmt::Debug for OpaqueEnrollment {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpaqueEnrollment")
            .field("user_id", &self.user_id)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}
