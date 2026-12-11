//! Route tests: the auth router and guard over core's in-memory fakes, driven with
//! `tower::ServiceExt::oneshot`.

mod admin;
mod auth;
mod email;
mod limits;
mod merge;
mod methods;
mod mfa;
mod oidc;
mod opaque;
mod passkey;
mod recovery;
mod signup;
mod support;
mod vault;
mod webauthn;
