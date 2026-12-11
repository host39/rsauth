//! `OpaqueServer`: the server side of OPAQUE (RFC 9807), and `OpaqueRepository`: the storage of
//! OPAQUE records and of the server's states between round trips. Only `OpaqueService`, the
//! administrator's enrollments, and the vault's password slots (ADR-016) use them, and only while
//! password sign-in is enabled (ADR-011).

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
/// Every write that changes an account's credentials runs in one transaction that first locks
/// the account's row, so concurrent changes queue.
#[async_trait]
pub trait OpaqueRepository: Send + Sync {
    /// The account and its OPAQUE record (if any), matched case-insensitively.
    async fn find(&self, username: &Username) -> AuthResult<Option<(User, Option<OpaqueRecord>)>>;

    /// The credential identifier of the account's record, random per registration (a sign-up,
    /// a password change, an enrollment, or a rekey), when the record was made with `suite` and
    /// one of the server keys `keys` (base64url) of this server's setups (the current one, and
    /// the previous one during a rotation); `None` while the account has no record or only one
    /// of another suite or setup, which no sign-in accepts. The vault binds password slots to
    /// its digest (ADR-016).
    async fn identifier(
        &self,
        user: UserId,
        suite: &str,
        keys: &[String],
    ) -> AuthResult<Option<Vec<u8>>>;

    /// How many records of `suite` carry the server key `server_key` (base64url): the accounts
    /// still on a setup (ADR-017).
    async fn count(&self, suite: &str, server_key: &str) -> AuthResult<u64>;

    /// Self-registration with an OPAQUE record, in one transaction: take a fixed advisory lock
    /// (the one `UserRepository::update` takes), count the active administrators
    /// ([`User::is_active_administrator`]), call [`RegisterPolicy::decide`] with that count, and
    /// insert the user with the decided role (`user.role` is ignored) plus the record. Because
    /// the decision is made inside the lock, two concurrent first registrations produce exactly
    /// one administrator; the other fails with `SetupRequired` or `RegistrationClosed`, or
    /// becomes a plain user. `UsernameTaken` when the username is in use.
    async fn sign_up(
        &self,
        user: NewUser,
        record: NewRecord,
        policy: RegisterPolicy,
    ) -> AuthResult<User>;

    /// Stores the account's record (or replaces it, keeping `created_at`) and deletes any
    /// pending enrollment, in one transaction. `NotFound` when the account is missing.
    async fn save(&self, user: UserId, record: NewRecord) -> AuthResult<()>;

    /// Moves the account's record to the current setup after a sign-in under the previous one
    /// (ADR-017): replaces it with `record` (keeping `created_at`) only while it is still the
    /// record the sign-in proved (of `record.suite`, with the server key `from` and the
    /// credential identifier `proved`), under the account's row lock; `false` (nothing changed)
    /// when the record changed meanwhile or is gone. Pending enrollments stay.
    async fn rekey(
        &self,
        user: UserId,
        from: &str,
        proved: &[u8],
        record: NewRecord,
    ) -> AuthResult<bool>;

    /// Creates an account an administrator invites: no credential, only `enrollment` (for
    /// `user.id`), in one transaction. `UsernameTaken` when the username is in use.
    async fn invite(&self, user: NewUser, enrollment: &OpaqueEnrollment) -> AuthResult<User>;

    /// An administrator's reset to an enrollment: deletes the account's record and stores
    /// `enrollment` in place of any earlier one, in one transaction.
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
