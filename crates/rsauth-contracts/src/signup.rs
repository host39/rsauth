//! DTOs for self-signup with administrator approval (ADR-014): a pending account's request
//! (`POST /auth/signup`), and the decision page's reads and decisions on an approval link's token
//! (`POST /auth/signup/review` and `POST /auth/signup/decide`).
//!
//! Types that carry an address, a note, or a token print `***` for them in `Debug`.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::auth::SignInMethod;
use crate::user::UserResponse;

const REDACTED: &str = "***";

/// `POST /auth/signup`: what a pending account tells the administrators. Both optional.
#[derive(Clone, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::SignupSubmitRequest)]
pub struct SignupSubmitRequest {
    /// Where to tell the person the decision; ignored when the account has a verified address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Who the person is and why they want an account, at most 1000 characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl fmt::Debug for SignupSubmitRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SignupSubmitRequest")
            .field("email", &self.email.as_ref().map(|_| REDACTED))
            .field("note", &self.note.as_ref().map(|_| REDACTED))
            .finish()
    }
}

/// `POST /auth/signup/review` and `POST /auth/signup/decide`: the token from an approval link
/// (the `token` fragment of the page the link opens).
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::SignupTokenRequest)]
pub struct SignupTokenRequest {
    pub token: String,
}

impl fmt::Debug for SignupTokenRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SignupTokenRequest")
            .field("token", &REDACTED)
            .finish()
    }
}

/// What an approval link decides.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "lowercase")]
#[schema(as = rsauth::SignupVerdict)]
#[non_exhaustive]
pub enum SignupVerdict {
    /// The account may use the application.
    Approve,
    /// The account is deleted.
    Reject,
}

impl From<rsauth_core::Verdict> for SignupVerdict {
    fn from(verdict: rsauth_core::Verdict) -> Self {
        match verdict {
            rsauth_core::Verdict::Reject => Self::Reject,
            _ => Self::Approve,
        }
    }
}

/// `POST /auth/signup/review`: the request an approval link belongs to, for the decision page.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export, optional_fields))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::SignupReviewResponse)]
pub struct SignupReviewResponse {
    /// The pending account.
    pub user: UserResponse,
    /// What pressing the page's button decides.
    pub verdict: SignupVerdict,
    /// The sign-in method the account signed up with.
    pub method: SignInMethod,
    /// Where the person is told the decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Whether the sign-in method proved `email`; a typed address is not verified.
    pub email_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub requested_at: DateTime<Utc>,
    /// When the approval links stop working.
    pub expires_at: DateTime<Utc>,
}

impl fmt::Debug for SignupReviewResponse {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SignupReviewResponse")
            .field("verdict", &self.verdict)
            .field("method", &self.method)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// `POST /auth/signup/decide`: what was decided, and the account as it is now (approved), or as
/// it was before it was deleted (rejected).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS), ts(export))]
#[serde(rename_all = "camelCase")]
#[schema(as = rsauth::SignupDecisionResponse)]
pub struct SignupDecisionResponse {
    pub user: UserResponse,
    pub verdict: SignupVerdict,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_read_camel_case_and_hide_secrets() {
        let body: SignupSubmitRequest = serde_json::from_str(r#"{"note":"Hi"}"#).expect("reads");
        assert_eq!(body.note.as_deref(), Some("Hi"));
        assert!(body.email.is_none());
        assert!(!format!("{body:?}").contains("Hi"));
        let token: SignupTokenRequest = serde_json::from_str(r#"{"token":"abc"}"#).expect("reads");
        assert!(!format!("{token:?}").contains("abc"));
        assert_eq!(
            serde_json::to_value(SignupVerdict::Reject).expect("writes"),
            "reject"
        );
    }
}
