//! `Mailer`: how email sign-in, password recovery, and self-signup get their mail out. The application implements it (SMTP, a mail
//! provider's API, a queue); RsAuth never sends mail itself.

use std::fmt;

use async_trait::async_trait;

use crate::entities::Purpose;
use crate::error::AuthResult;
use crate::values::Email;

/// Delivers one message. Called after `POST /auth/email/start` has answered (the route runs the
/// delivery detached), so a slow mail server does not show in response times. Return
/// `AuthError::internal("<dotted.key>", error)` on failure; it is logged, never shown to the
/// client. Never log the message's text, HTML, code, or link.
#[async_trait]
pub trait Mailer: Send + Sync {
    async fn send(&self, mail: &Mail) -> AuthResult<()>;
}

/// One message: the recipient, a subject, a plain text body, and an HTML body, ready to send.
/// The code and link are also available on their own, for applications that render their own
/// template. `Debug` prints the masked recipient and the subject only.
#[derive(Clone, Eq, PartialEq)]
pub struct Mail {
    pub(crate) to: Email,
    pub(crate) subject: String,
    pub(crate) text: String,
    pub(crate) html: String,
    pub(crate) code: String,
    pub(crate) link: Option<String>,
    pub(crate) purpose: Purpose,
    pub(crate) reject: Option<String>,
}

impl Mail {
    /// The recipient's address.
    pub fn to(&self) -> &str {
        self.to.as_str()
    }

    /// The recipient, for masked logging ([`Email::masked`]).
    pub fn recipient(&self) -> &Email {
        &self.to
    }

    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// The plain text body.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The HTML body (every inserted value is escaped).
    pub fn html(&self) -> &str {
        &self.html
    }

    /// The one-time code as the mail shows it (`ABCD-EFGH`); empty for a notice
    /// ([`Purpose::Changed`]). Secret.
    pub fn code(&self) -> &str {
        &self.code
    }

    /// The sign-in link (the configured URL with `token=...`); `None` for an address change,
    /// which mails a code only, and for a notice. Secret.
    pub fn link(&self) -> Option<&str> {
        self.link.as_deref()
    }

    /// An approval mail's reject link ([`Purpose::Signup`]); [`Mail::link`] is its approve
    /// link. `None` for every other mail. Secret.
    pub fn reject_link(&self) -> Option<&str> {
        self.reject.as_deref()
    }

    /// Whether the mail signs someone in, confirms a new address, tells the previous address
    /// that the account's address changed, asks the administrators to decide on a signup, or
    /// tells the person the decision.
    pub fn purpose(&self) -> Purpose {
        self.purpose
    }
}

impl fmt::Debug for Mail {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Mail")
            .field("to", &self.to)
            .field("subject", &self.subject)
            .field("purpose", &self.purpose)
            .finish_non_exhaustive()
    }
}
