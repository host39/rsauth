//! Value objects that validate on construction: `UserId`, `SessionId`, `Username`, `DisplayName`,
//! `Password`, `Role`, `Email`, `SessionToken`, `TokenHash`, `ClientInfo`, `AuthMethod`,
//! `Assurance`, `IpRange`, `Page`, `FactorKind`, and `RpId`, and the opaque values of the
//! end-to-end encryption vault (`Kid`, `Wrap`, `Seal`, `SlotKind`, `VaultScheme`, ...).
//!
//! Secrets (`Password`, `SessionToken`, `TokenHash`) redact themselves in `Debug` and are never
//! logged, and are compared in constant time with [`same`].

pub mod base64;
mod client;
mod compare;
mod display_name;
mod email;
mod factor;
mod ids;
mod ip_range;
mod method;
mod page;
mod password;
mod role;
pub(crate) mod rp_id;
mod token;
mod username;
mod vault;

pub use crate::values::client::ClientInfo;
pub use crate::values::compare::same;
pub use crate::values::display_name::DisplayName;
pub use crate::values::email::Email;
pub use crate::values::factor::FactorKind;
pub use crate::values::ids::{ChallengeId, PasskeyId, SessionId, UserId};
pub use crate::values::ip_range::IpRange;
pub use crate::values::method::{Assurance, AuthMethod};
pub use crate::values::page::Page;
pub use crate::values::password::Password;
pub use crate::values::role::Role;
pub use crate::values::rp_id::RpId;
pub use crate::values::token::{SessionToken, TokenHash};
pub use crate::values::username::Username;
pub use crate::values::vault::{
    ARGON2ID, CredentialId, KdfParams, Kid, Label, MAX_LANES, MAX_MEMORY, MAX_PASSES, MIN_MEMORY,
    PrfSalt, Proof, STRONG_MEMORY, Salt, Scheme, Seal, SlotId, SlotKind, VaultScheme, Verifier,
    Wrap,
};
