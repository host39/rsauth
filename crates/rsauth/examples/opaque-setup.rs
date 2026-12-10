//! Prints a new OPAQUE server setup for `AUTH_OPAQUE_SETUP` (ADR-011):
//!
//! ```sh
//! cargo run -p rsauth --features opaque --example opaque-setup
//! ```
//!
//! Every OPAQUE record depends on the setup: store it like a signing key, keep it as long as the
//! records, and give every instance the same value.

use std::io::Write;

fn main() -> std::io::Result<()> {
    writeln!(std::io::stdout(), "{}", rsauth::opaque::generate_setup())
}
