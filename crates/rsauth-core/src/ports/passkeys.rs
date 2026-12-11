//! `PasskeyRepository` (registered keys and ceremonies) and `PasskeyVerifier` (the WebAuthn
//! checks), needed only while security keys are a second factor (`AUTH_MFA_WEBAUTHN`,
//! ADR-009). While they are off, neither is ever called. The calls of passkey sign-in
//! ([`PasskeyRepository::find`], [`PasskeyRepository::issue`], [`PasskeyRepository::redeem`],
//! [`PasskeyRepository::purge`], ADR-015) run only while `passkey` is in `AUTH_METHODS`.

use async_trait::async_trait;
use chrono::{DateTime, Utc};

use crate::entities::{
    Added, Assertion, Attestation, Ceremony, CeremonyPurpose, Expectation, NewCredential, Passkey,
    PasskeyChallenge, Rejection, Removal, Verified,
};
use crate::error::AuthResult;
use crate::values::{PasskeyId, TokenHash, UserId};

/// Storage of security keys and their ceremonies. Every step that decides something is one
/// atomic statement or transaction.
#[async_trait]
pub trait PasskeyRepository: Send + Sync {
    /// The account's keys, oldest first.
    async fn list(&self, user: UserId) -> AuthResult<Vec<Passkey>>;

    /// Stores a new key, in one transaction with the checks: [`Added::Full`] when the account
    /// holds `max` keys, [`Added::Taken`] when the credential id is registered already (to any
    /// account). With `enrollment` (the hash of an enrollment challenge), also consumes that
    /// challenge while it is open at the key's `created_at`, and refuses with [`Added::Spent`]
    /// when it is gone or [`Added::Enrolled`] when the account has a primary factor by now;
    /// either way nothing is stored.
    async fn add(
        &self,
        key: &Passkey,
        max: usize,
        enrollment: Option<&TokenHash>,
    ) -> AuthResult<Added>;

    /// Renames a key of the account; `false` when it has no such key.
    async fn rename(&self, user: UserId, id: PasskeyId, label: &str) -> AuthResult<bool>;

    /// Deletes a key of the account, and its recovery codes when no primary factor remains, in
    /// one transaction. With `keep`, refuses ([`Removal::Last`]) to delete the account's last
    /// primary factor.
    async fn remove(&self, user: UserId, id: PasskeyId, keep: bool) -> AuthResult<Removal>;

    /// Records an accepted use of `seen`: its new signature counter and backup state, and
    /// `last_used_at`, while its stored counter is still `seen.sign_count`; `false` otherwise
    /// (a parallel use won).
    async fn used(
        &self,
        seen: &Passkey,
        sign_count: u32,
        backup_state: bool,
        at: DateTime<Utc>,
    ) -> AuthResult<bool>;

    /// Stores a ceremony, replacing the account's open one of the same purpose. `NotFound` when
    /// the account no longer exists.
    async fn start(&self, ceremony: &Ceremony) -> AuthResult<()>;

    /// Takes (deletes and returns) the account's ceremony of `purpose` with this binding while
    /// it is open at `at`; a ceremony works once.
    async fn take(
        &self,
        user: UserId,
        purpose: CeremonyPurpose,
        binding: &[u8],
        at: DateTime<Utc>,
    ) -> AuthResult<Option<Ceremony>>;

    /// The key with this credential id, of any account (passkey sign-in, ADR-015).
    async fn find(&self, credential_id: &[u8]) -> AuthResult<Option<Passkey>>;

    /// Stores the challenge of a passkey sign-in ceremony, which belongs to no account yet.
    async fn issue(&self, challenge: &PasskeyChallenge) -> AuthResult<()>;

    /// Takes (deletes and returns) the passkey sign-in challenge with this token hash while it
    /// is open at `at`; a challenge works once.
    async fn redeem(
        &self,
        hash: &TokenHash,
        at: DateTime<Utc>,
    ) -> AuthResult<Option<PasskeyChallenge>>;

    /// Deletes passkey sign-in challenges that expired at or before `before`; returns how many.
    async fn purge(&self, before: DateTime<Utc>) -> AuthResult<u64>;
}

/// The WebAuthn checks of a registration and an assertion, implemented by `WebAuthnVerifier` in
/// `rsauth-webauthn`. Pure computation on bytes: the core decides which challenge, relying
/// party, and key apply, and keeps the rules around the answer (sign counts, lockout).
pub trait PasskeyVerifier: Send + Sync {
    /// Checks a registration response: the client data (type `webauthn.create`, challenge,
    /// origin), the authenticator data (relying party id hash, user presence, user verification
    /// when required, an attested credential), and the attestation statement. Returns the new
    /// credential.
    fn register(
        &self,
        expected: &Expectation<'_>,
        response: &Attestation,
    ) -> Result<NewCredential, Rejection>;

    /// Checks an assertion with the stored COSE `public_key`: the client data (type
    /// `webauthn.get`, challenge, origin), the authenticator data (relying party id hash, user
    /// presence, user verification when required), and the signature over the authenticator
    /// data and the hash of the client data.
    fn authenticate(
        &self,
        expected: &Expectation<'_>,
        response: &Assertion,
        public_key: &[u8],
    ) -> Result<Verified, Rejection>;
}
