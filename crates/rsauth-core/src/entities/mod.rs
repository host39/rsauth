//! Entities: `User` (with its `Lockout` state), `PasswordCredential`, `Session`, the external
//! `Identity` linked to an account, the `Challenge` of email sign-in, and the `Principal` a verified request carries, plus the
//! repository inputs that create or change them.
//!
//! Entity fields are public so adapters can build them from storage. Applications read them but
//! should not construct them; new fields may appear in any release.

mod challenge;
mod credential;
mod identity;
mod lockout;
mod mfa;
mod opaque;
mod passkey;
mod principal;
mod session;
mod signup;
mod user;
mod vault;

pub use crate::entities::challenge::{
    Attempt, CODE_ALPHABET, CODE_CHARS, Challenge, ChallengeKey, Purpose, code, display_code,
    read_code,
};
pub use crate::entities::credential::{NewPassword, PasswordCredential};
pub(crate) use crate::entities::identity::derive_username;
pub use crate::entities::identity::{Identity, IdentityKey, Provider};
pub use crate::entities::lockout::{Lockout, Reservation, Subject};
pub use crate::entities::mfa::{
    Factors, MfaChallenge, MfaPurpose, RECOVERY_CHARS, RECOVERY_CODES, TotpFactor,
    display_recovery, read_recovery, recovery_code,
};
pub use crate::entities::opaque::{
    NewRecord, OpaqueEnrollment, OpaquePurpose, OpaqueRecord, OpaqueState,
};
pub use crate::entities::passkey::{
    ALGORITHMS, Added, Assertion, Attestation, Ceremony, CeremonyPurpose, CreationOptions, EDDSA,
    ES256, Expectation, KeyDescriptor, MAX_PASSKEYS, NewCredential, PUBLIC_KEY, Passkey, RS256,
    Rejection, Removal, RequestOptions, Verified, check_credential, check_prf,
};
pub use crate::entities::principal::Principal;
pub use crate::entities::session::Session;
pub use crate::entities::signup::{MAX_NOTE_CHARS, SignupRequest, Verdict};
pub use crate::entities::user::{Admission, NewUser, RegisterPolicy, User, UserPatch};
pub use crate::entities::vault::{KeySlot, MAX_SLOTS, Vault, VaultStatus};
