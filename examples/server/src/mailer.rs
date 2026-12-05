//! `LogMailer`: **development only.** Logs each mail instead of sending it, so email sign-in can
//! be tried without a mail server. By default it logs only the masked recipient and the subject;
//! the code and link are written to the log only when the developer turns that on explicitly
//! with `EXAMPLE_DEV_MAIL_LOG=true`. Never turn it on in a deployment: anyone who reads the logs
//! could then sign in as anyone. A real application implements `rsauth::Mailer` with its own SMTP
//! client (for example `lettre`) or its mail provider's API; see "Email Sign-In" in
//! `docs/integration.md`.

use async_trait::async_trait;
use rsauth::{AuthResult, Mail, Mailer};

/// The variable that lets [`LogMailer`] write codes and links to the log.
pub const REVEAL_VARIABLE: &str = "EXAMPLE_DEV_MAIL_LOG";

#[derive(Clone, Copy, Debug, Default)]
pub struct LogMailer {
    /// Whether codes and links go to the log (`EXAMPLE_DEV_MAIL_LOG=true`). Off by default.
    reveal: bool,
}

impl LogMailer {
    /// A mailer that logs codes and links only when `reveal` is set.
    pub fn new(reveal: bool) -> Self {
        Self { reveal }
    }

    /// Reads `EXAMPLE_DEV_MAIL_LOG`: only the exact value `true` turns revealing on.
    pub fn parse(value: Option<&str>) -> Self {
        Self::new(value.map(str::trim) == Some("true"))
    }
}

#[async_trait]
impl Mailer for LogMailer {
    async fn send(&self, mail: &Mail) -> AuthResult<()> {
        if self.reveal {
            tracing::warn!(
                to = %mail.recipient(),
                subject = mail.subject(),
                code = mail.code(),
                link = mail.link(),
                "example.mail.dev-only-not-sent"
            );
        } else {
            tracing::info!(
                to = %mail.recipient(),
                subject = mail.subject(),
                "example.mail.not-sent"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reveals_only_with_the_explicit_flag() {
        assert!(!LogMailer::parse(None).reveal);
        assert!(!LogMailer::parse(Some("1")).reveal);
        assert!(!LogMailer::parse(Some("yes")).reveal);
        assert!(!LogMailer::default().reveal);
        assert!(LogMailer::parse(Some("true")).reveal);
    }
}
