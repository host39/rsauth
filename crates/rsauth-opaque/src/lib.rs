//! OPAQUE (RFC 9807) for RsAuth (ADR-011): [`Server`] implements the core `OpaqueServer` port
//! with opaque-ke, and [`Registration`] and [`Login`] are a Rust client of the same cipher
//! suite, for native applications, tools, and tests. The suite is ristretto255 for the OPRF and
//! the key exchange, 3DH with SHA-512, and Argon2id key stretching on the client (`t = 3`,
//! `m = 64 MiB`, `p = 4`, zero salt), the defaults of the npm package `@serenity-kit/opaque`, so
//! browsers that use it and this client make records the same server opens.
//!
//! No IO: randomness comes from the operating system.

mod client;
mod server;
mod suite;

pub use crate::client::{ClientError, LoggedIn, Login, Registered, Registration};
pub use crate::server::{Server, generate_setup};
pub use crate::suite::SUITE;
