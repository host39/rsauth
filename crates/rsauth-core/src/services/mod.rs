//! Use cases over the ports. One service per sign-in method, each built only while its method is
//! enabled: `PasswordService` (registration, sign-in with a password, sessions, password
//! changes) and `MicrosoftService` (Microsoft Entra ID access tokens). `AuthService` holds the
//! enabled ones and serves what they share (token dispatch, setup status, the caller's account,
//! approval); `AdminService` administers accounts with the last-administrator guard;
//! `LoginGuard` is the account lockout and per-IP failure limit of password sign-in; and
//! `RateLimiter` limits the public routes.

mod admin;
mod auth;
#[cfg(test)]
mod fixture;
mod guard;
mod inputs;
mod limiter;
mod microsoft;
mod password;
mod setup;
mod shared;

pub use crate::services::admin::AdminService;
pub use crate::services::auth::AuthService;
pub use crate::services::guard::{LoginGuard, Slot};
pub use crate::services::inputs::{NewAccount, Registration, SetupStatus, SignedIn, UserChanges};
pub use crate::services::limiter::RateLimiter;
pub use crate::services::microsoft::MicrosoftService;
pub use crate::services::password::PasswordService;
