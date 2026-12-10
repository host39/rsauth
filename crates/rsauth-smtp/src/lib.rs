//! RsAuth's opt-in SMTP mailer ([ADR-013](../../docs/adr/013-smtp-mailer.md)): [`SmtpMailer`]
//! implements the core `Mailer` port with lettre over TLS (`smtps://`) or STARTTLS
//! (`tls=required`), rustls on aws-lc-rs with the hybrid post-quantum key exchange first, and
//! the bundled Mozilla roots. [`SmtpConfig`] reads the `AUTH_SMTP_*` variables. The facade
//! exposes it as `rsauth::smtp` (feature `smtp`, off by default); an application that brings
//! its own `Mailer` keeps it.
//!
//! lettre builds its TLS configuration on the process's default rustls provider when the
//! application installed one, and on aws-lc-rs otherwise; this crate installs nothing.

mod config;
mod mailer;

pub use crate::config::{SmtpBuilder, SmtpConfig};
pub use crate::mailer::SmtpMailer;
