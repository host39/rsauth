//! `LogMailer`: **development only.** Writes each sign-in mail (code and link included) to the
//! log instead of sending it, so email sign-in can be tried without a mail server. Never use it
//! in production: anyone who reads the logs can sign in as anyone. A real application implements
//! `rsauth::Mailer` with its own SMTP client (for example `lettre`) or its mail provider's API;
//! see "Email Sign-In" in `docs/integration.md`.

use async_trait::async_trait;
use rsauth::{AuthResult, Mail, Mailer};

#[derive(Clone, Copy, Debug, Default)]
pub struct LogMailer;

#[async_trait]
impl Mailer for LogMailer {
    async fn send(&self, mail: &Mail) -> AuthResult<()> {
        tracing::warn!(
            to = mail.to(),
            subject = mail.subject(),
            code = mail.code(),
            link = mail.link(),
            "example.mail.dev-only-not-sent"
        );
        Ok(())
    }
}
