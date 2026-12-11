//! `SmtpMailer`: the core [`Mailer`] port over SMTP with lettre (tokio, rustls). Each mail goes
//! out as plain text and HTML alternatives, from the configured sender. Failures log
//! `rsauth.mail.send.failed` with the masked recipient only; the URL and its credentials are
//! never logged.

use std::time::Duration;

use async_trait::async_trait;
use lettre::message::{Mailbox, MultiPart};
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use rsauth_core::{AuthError, AuthResult, Mail, Mailer};

use crate::config::{Delivery, SmtpConfig, mailbox};

/// Sends RsAuth's mail through an SMTP server, or logs it in development mode
/// ([`SmtpConfig::log`]).
pub struct SmtpMailer {
    transport: Option<AsyncSmtpTransport<Tokio1Executor>>,
    from: Mailbox,
    reply_to: Option<Mailbox>,
}

impl SmtpMailer {
    /// The mailer for `config`; connects on the first mail. Must run inside a Tokio runtime (the
    /// connection pool). Use [`SmtpMailer::start`] to honor `AUTH_SMTP_CHECK`.
    pub fn new(config: &SmtpConfig) -> AuthResult<Self> {
        let from = mailbox(&config.from).ok_or_else(|| {
            AuthError::internal(
                "rsauth.mail.from.invalid",
                "AUTH_SMTP_FROM is not a mailbox",
            )
        })?;
        let reply_to = match config.reply_to.as_deref() {
            Some(reply_to) => Some(mailbox(reply_to).ok_or_else(|| {
                AuthError::internal(
                    "rsauth.mail.reply-to.invalid",
                    "AUTH_SMTP_REPLY_TO is not a mailbox",
                )
            })?),
            None => None,
        };
        let transport = match &config.delivery {
            Delivery::Smtp { url, timeout, .. } => Some(transport(url, *timeout)?),
            Delivery::Log => {
                tracing::warn!("rsauth.mail.log-only");
                None
            }
        };
        Ok(Self {
            transport,
            from,
            reply_to,
        })
    }

    /// [`SmtpMailer::new`], then, with `AUTH_SMTP_CHECK`, [`SmtpMailer::check`]: a wrong host or
    /// wrong credentials fail here, at startup, instead of on the first mail.
    pub async fn start(config: &SmtpConfig) -> AuthResult<Self> {
        let mailer = Self::new(config)?;
        if config.checks() {
            mailer.check().await?;
        }
        Ok(mailer)
    }

    /// Connects to the server once (TLS, `EHLO`, and the login when the URL has credentials).
    /// Does nothing in development mode.
    pub async fn check(&self) -> AuthResult<()> {
        let Some(transport) = &self.transport else {
            return Ok(());
        };
        match transport.test_connection().await {
            Ok(true) => {
                tracing::info!("rsauth.mail.checked");
                Ok(())
            }
            Ok(false) => Err(AuthError::internal(
                "rsauth.mail.check.failed",
                "the SMTP server did not answer",
            )),
            Err(error) => Err(AuthError::internal("rsauth.mail.check.failed", error)),
        }
    }

    /// The message for `mail`: plain text and HTML alternatives.
    fn message(&self, mail: &Mail) -> AuthResult<Message> {
        let to: Mailbox = mail
            .to()
            .parse()
            .map_err(|error| AuthError::internal("rsauth.mail.address.invalid", error))?;
        let mut builder = Message::builder()
            .from(self.from.clone())
            .to(to)
            .subject(mail.subject());
        if let Some(reply_to) = &self.reply_to {
            builder = builder.reply_to(reply_to.clone());
        }
        builder
            .multipart(MultiPart::alternative_plain_html(
                mail.text().to_owned(),
                mail.html().to_owned(),
            ))
            .map_err(|error| AuthError::internal("rsauth.mail.build.failed", error))
    }
}

#[async_trait]
impl Mailer for SmtpMailer {
    async fn send(&self, mail: &Mail) -> AuthResult<()> {
        let message = self.message(mail)?;
        let Some(transport) = &self.transport else {
            logged(mail);
            return Ok(());
        };
        match transport.send(message).await {
            Ok(_) => {
                tracing::info!(to = %mail.recipient(), purpose = %mail.purpose(), "rsauth.mail.sent");
                Ok(())
            }
            Err(error) => {
                tracing::warn!(to = %mail.recipient(), purpose = %mail.purpose(), error = %error, "rsauth.mail.send.failed");
                Err(AuthError::internal("rsauth.mail.send.failed", error))
            }
        }
    }
}

/// The transport of `url` with `timeout`. lettre's error may quote the URL, password included,
/// so it is never passed on.
fn transport(url: &str, timeout: Duration) -> AuthResult<AsyncSmtpTransport<Tokio1Executor>> {
    let builder = AsyncSmtpTransport::<Tokio1Executor>::from_url(url).map_err(|_| {
        AuthError::internal("rsauth.mail.url.invalid", "AUTH_SMTP_URL is not accepted")
    })?;
    Ok(builder.timeout(Some(timeout)).build())
}

#[cfg(test)]
mod tests;

/// The log mode's record of a mail it did not send: never its code or link.
fn logged(mail: &Mail) {
    tracing::warn!(
        to = %mail.recipient(),
        purpose = %mail.purpose(),
        subject = mail.subject(),
        "rsauth.mail.logged"
    );
}
