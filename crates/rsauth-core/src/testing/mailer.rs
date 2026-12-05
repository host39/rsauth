//! `FakeMailer`: keeps every message instead of sending it, for tests to read the code and link.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};

use async_trait::async_trait;

use crate::error::{AuthError, AuthResult};
use crate::ports::{Mail, Mailer};

#[derive(Debug, Default)]
pub struct FakeMailer {
    sent: Mutex<Vec<Mail>>,
    failing: AtomicBool,
}

impl FakeMailer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Every message sent so far, oldest first.
    pub fn sent(&self) -> Vec<Mail> {
        self.sent
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The newest message to `to`.
    pub fn last(&self, to: &str) -> Option<Mail> {
        self.sent().into_iter().rev().find(|mail| mail.to() == to)
    }

    /// The token of a message's link (the `token` fragment parameter).
    pub fn token(mail: &Mail) -> Option<String> {
        let link = mail.link()?;
        let (_, query) = link.split_once('#')?;
        query
            .split('&')
            .find_map(|pair| pair.strip_prefix("token="))
            .map(str::to_owned)
    }

    /// While on, every send fails with an internal error, as if the mail server were down.
    pub fn set_failing(&self, failing: bool) {
        self.failing.store(failing, Ordering::SeqCst);
    }
}

#[async_trait]
impl Mailer for FakeMailer {
    async fn send(&self, mail: &Mail) -> AuthResult<()> {
        if self.failing.load(Ordering::SeqCst) {
            return Err(AuthError::internal(
                "rsauth.memory.mail-failed",
                "the mailer is set to fail",
            ));
        }
        self.sent
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(mail.clone());
        Ok(())
    }
}
