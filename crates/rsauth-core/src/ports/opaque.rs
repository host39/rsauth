//! `OpaqueServer`: the server side of OPAQUE (RFC 9807), and `OpaqueRepository`: the storage of
//! OPAQUE records and of the server's states between round trips. Only `OpaqueService` (and
//! the classic password operations that hand an account over to OPAQUE) use them, and only
//! while `AUTH_PASSWORD_PROTOCOL` includes OPAQUE (ADR-011).

use std::net::IpAddr;

use async_trait::async_trait;
use chrono::{DateTime, Utc};

use crate::entities::{
    NewRecord, NewUser, OpaqueEnrollment, OpaquePurpose, OpaqueRecord, OpaqueState, RegisterPolicy,
    User,
};
use crate::error::AuthResult;
use crate::values::{TokenHash, UserId, Username};

/// The OPAQUE protocol on the server (`rsauth-opaque` implements it with opaque-ke). Stateless:
/// every call receives the server setup (`AUTH_OPAQUE_SETUP`), and the core stores the states
/// a call returns. The work is a few group operations: the key stretching (Argon2id) runs on
/// the client only.
///
/// Methods that read client messages answer `Ok(None)` (or `false`) for a message that does not
/// parse, and `Err` only for a failure of the server's own data (a setup or record that does
/// not parse).
pub trait OpaqueServer: Send + Sync {
    /// The protocol version and cipher suite records made by this server carry. A record of
    /// another suite is treated as missing, so a later suite can run beside this one.
    fn suite(&self) -> &'static str;

    /// The server's public key in `setup`, which every record made under it carries; `Err`
    /// when the setup does not parse.
    fn public_key(&self, setup: &[u8]) -> AuthResult<Vec<u8>>;

    /// The answer to a client's registration request, with the OPRF key that `identifier`
    /// derives from the setup's seed.
    fn register(
        &self,
        setup: &[u8],
        request: &[u8],
        identifier: &[u8],
    ) -> AuthResult<Option<Vec<u8>>>;

    /// The record to store for a client's registration upload; `None` when it does not parse.
    fn record(&self, upload: &[u8]) -> Option<Vec<u8>>;

    /// The server's half of a sign-in: the state to keep for [`OpaqueServer::finish`] and the
    /// credential response for the client. Without a `record` it answers with a fake record
    /// that no password opens, indistinguishable from a real one.
    fn start(
        &self,
        setup: &[u8],
        record: Option<&[u8]>,
        request: &[u8],
        identifier: &[u8],
    ) -> AuthResult<Option<(Vec<u8>, Vec<u8>)>>;

    /// Whether the client's credential finalization proves the password the record was made
    /// with: `false` for a wrong password, a fake record, or a message that does not parse.
    fn finish(&self, state: &[u8], finalization: &[u8]) -> bool;
}

/// Storage for OPAQUE records (`auth.opaque_credentials`), the server's states between round
/// trips (`auth.opaque_states`), and the enrollments administrators hand out
/// (`auth.opaque_enrollments`).
///
/// Every write that changes an account's credentials (here, and `UserRepository::set_password`)
/// runs in one transaction that first locks the account's row, so concurrent changes queue and
/// an account never ends up with both a classic password and an OPAQUE record.
#[async_trait]
pub trait OpaqueRepository: Send + Sync {
    /// The account and its OPAQUE record (if any), matched case-insensitively.
    async fn find(&self, username: &Username) -> AuthResult<Option<(User, Option<OpaqueRecord>)>>;

    /// Self-registration with an OPAQUE record and no classic password, under the same rules
    /// as `UserRepository::register`: one transaction that takes the registration lock, counts
    /// the active administrators, calls [`RegisterPolicy::decide`], and inserts the user and
    /// the record.
    async fn sign_up(
        &self,
        user: NewUser,
        record: NewRecord,
        policy: RegisterPolicy,
    ) -> AuthResult<User>;

    /// Stores the account's record (or replaces it, keeping `created_at`) and deletes its
    /// classic password credential and any pending enrollment, in one transaction, so the
    /// account cannot sign in with the classic protocol again. `NotFound` when the account is
    /// missing.
    async fn save(&self, user: UserId, record: NewRecord) -> AuthResult<()>;

    /// Creates an account an administrator invites: no credential, only `enrollment` (for
    /// `user.id`), in one transaction. `UsernameTaken` when the username is in use.
    async fn invite(&self, user: NewUser, enrollment: &OpaqueEnrollment) -> AuthResult<User>;

    /// An administrator's reset to an enrollment: deletes the account's record and classic
    /// password and stores `enrollment` in place of any earlier one, in one transaction.
    /// `NotFound` when the account is missing.
    async fn reset(&self, enrollment: &OpaqueEnrollment) -> AuthResult<()>;

    /// A password recovery's enrollment: stores `enrollment` in place of any earlier one and
    /// keeps the account's password until the enrollment is used (`enroll`), so a recovery
    /// the person does not finish leaves the account as it was. `NotFound` when the account
    /// is missing.
    async fn offer(&self, enrollment: &OpaqueEnrollment) -> AuthResult<()>;

    /// The account and its enrollment stored under `hash`, if it has not expired at `at`.
    async fn enrollment(
        &self,
        hash: &TokenHash,
        at: DateTime<Utc>,
    ) -> AuthResult<Option<(User, OpaqueEnrollment)>>;

    /// Spends the account's enrollment stored under `hash` (unexpired at `record.at`) and stores
    /// the record in place of any credential, in one transaction; `false` (nothing changed)
    /// when no such enrollment is left: used, expired, or replaced by a newer one.
    async fn enroll(&self, user: UserId, hash: &TokenHash, record: NewRecord) -> AuthResult<bool>;

    /// Deletes and returns the account's open sign-in states that counted a failure against
    /// the client IP key `ip` (unexpired at `at`): a classic sign-in that succeeded releases
    /// the OPAQUE attempts it follows.
    async fn release(
        &self,
        user: UserId,
        ip: IpAddr,
        at: DateTime<Utc>,
    ) -> AuthResult<Vec<OpaqueState>>;

    /// Stores a state under its token hash.
    async fn start(&self, state: &OpaqueState) -> AuthResult<()>;

    /// Deletes and returns the state stored under `hash` for `purpose`, if it has not expired
    /// at `at`: a state is used once.
    async fn take(
        &self,
        hash: &TokenHash,
        purpose: OpaquePurpose,
        at: DateTime<Utc>,
    ) -> AuthResult<Option<OpaqueState>>;

    /// Deletes states and enrollments that expired before `before`; returns how many.
    async fn purge(&self, before: DateTime<Utc>) -> AuthResult<u64>;
}
