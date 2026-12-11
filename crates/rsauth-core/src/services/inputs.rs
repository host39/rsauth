//! Service inputs (validated by their constructors) and outputs.

use std::fmt;

use chrono::{DateTime, Utc};

use crate::config::{PasswordProtocol, Signups};
use crate::entities::{Assertion, Session, User, UserPatch};
use crate::error::AuthResult;
use crate::values::{AuthMethod, DisplayName, FactorKind, Password, Role, SessionToken, Username};

/// A fresh second factor: a current authenticator code or an unused recovery code, or an
/// assertion of a security key (ADR-009) answering the ceremony that
/// `MfaService::step_up_options` (or, at sign-in, `MfaService::sign_in_options`) started.
/// `&str` and `&String` convert into a code, `&Assertion` into a key.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum MfaProof<'a> {
    Code(&'a str),
    Key(&'a Assertion),
}

impl<'a> From<&'a str> for MfaProof<'a> {
    fn from(code: &'a str) -> Self {
        Self::Code(code)
    }
}

impl<'a> From<&'a String> for MfaProof<'a> {
    fn from(code: &'a String) -> Self {
        Self::Code(code)
    }
}

impl<'a> From<&'a Assertion> for MfaProof<'a> {
    fn from(assertion: &'a Assertion) -> Self {
        Self::Key(assertion)
    }
}

/// What `GET /auth/setup` reports, for first-run and sign-in screens.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct SetupStatus {
    /// No active administrator exists yet: the first one needs the setup token (with password
    /// registration, or the Microsoft setup route).
    pub needs_setup: bool,
    /// Who may register with a password (`AUTH_REGISTRATION`; always `off` while password
    /// sign-in is off): a `pending` registration signs in to an account that waits for approval.
    pub registration: Signups,
    /// The enabled sign-in methods, so a client shows only those.
    pub methods: Vec<AuthMethod>,
    /// How password sign-in proves the password (`AUTH_PASSWORD_PROTOCOL`), while `password`
    /// is enabled, so a client runs the classic routes or OPAQUE.
    pub password_protocol: Option<PasswordProtocol>,
    /// Where a client signs in with OpenID Connect, while `oidc` is enabled.
    pub oidc: Option<OidcProvider>,
    /// Password recovery by email is on (`AUTH_PASSWORD_RECOVERY_URL`), so a sign-in screen
    /// offers "Forgot password".
    pub password_recovery: bool,
}

/// The OpenID Connect provider a client signs in with: what a sign-in screen shows and what the
/// client's authorization request needs. Nothing in it is secret.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct OidcProvider {
    /// The provider's name for sign-in screens (`AUTH_OIDC_NAME`).
    pub name: String,
    /// The issuer URL; its discovery document names the authorization endpoint.
    pub issuer: String,
    /// The client id to sign in with.
    pub client_id: String,
}

/// A successful registration or sign-in. `token` is shown to the client once; only its hash is
/// stored.
#[derive(Clone, Debug)]
pub struct SignedIn {
    pub token: SessionToken,
    pub session: Session,
    pub user: User,
}

/// The outcome of a correct first factor while two-factor authentication may apply (ADR-008):
/// a session, or a second step the client finishes with [`MfaStep::challenge`].
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum SignIn {
    /// No second step: signed in.
    Session(Box<SignedIn>),
    /// The account has a second factor: finish with `MfaService::verify`.
    MfaRequired(MfaStep),
    /// The account's role requires a second factor and none is enrolled: enroll an
    /// authenticator with `MfaService::enroll` and `MfaService::finish`.
    EnrollmentRequired(MfaStep),
}

impl SignIn {
    /// The session, when no second step is needed.
    pub fn session(self) -> Option<SignedIn> {
        match self {
            Self::Session(signed) => Some(*signed),
            _ => None,
        }
    }
}

/// The server's answer to the first message of an OPAQUE run (ADR-011): the token that names
/// the server's state (shown to the client once; only its hash is stored), the protocol
/// message for the client, and when the state expires.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct OpaqueStep {
    pub token: SessionToken,
    /// A credential response (sign-in) or a registration response (registration, upgrade,
    /// enrollment).
    pub response: Vec<u8>,
    pub expires_at: DateTime<Utc>,
    /// An enrollment's: the account's username, so the client can show whose password it sets
    /// and sign in with it afterwards. `None` for the other operations.
    pub username: Option<Username>,
}

/// An enrollment an administrator handed out (ADR-011): the account, the single-use token the
/// user registers an OPAQUE password with (shown once; only its hash is stored), and when it
/// expires. Deliver the token to the person, for example in the fragment of a link to the
/// application's enrollment page. `Debug` hides the token.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Enrollment {
    pub user: User,
    pub token: SessionToken,
    pub expires_at: DateTime<Utc>,
}

/// The server's answer to the start of an OPAQUE password change: the state's token, the
/// credential response that lets the client prove the current password, and the registration
/// response for the new one.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct OpaqueChange {
    pub token: SessionToken,
    pub credential_response: Vec<u8>,
    pub registration_response: Vec<u8>,
    pub expires_at: DateTime<Utc>,
}

/// A pending second step: the challenge token (shown to the client once; only its hash is
/// stored), the factor kinds the account can use, and when the challenge expires.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct MfaStep {
    pub challenge: SessionToken,
    /// Empty for an enrollment challenge.
    pub factors: Vec<FactorKind>,
    pub expires_at: DateTime<Utc>,
}

/// A new authenticator secret, shown once: the base32 secret to type in and the `otpauth://`
/// URI to show as a QR code. `Debug` hides both.
#[derive(Clone)]
#[non_exhaustive]
pub struct TotpSetup {
    pub secret: String,
    pub uri: String,
}

impl fmt::Debug for TotpSetup {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TotpSetup")
            .field("secret", &"***")
            .field("uri", &"***")
            .finish()
    }
}

/// The caller's two-factor state, for account screens.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct MfaSummary {
    /// The kinds the account can verify with, primary ones first.
    pub factors: Vec<FactorKind>,
    /// Unused recovery codes.
    pub recovery_codes: u32,
    /// Whether the account's role requires a second factor (`AUTH_MFA_REQUIRED_ROLES`).
    pub required: bool,
}

/// A self-registration request.
#[derive(Clone, Debug)]
pub struct Registration {
    pub(crate) username: Username,
    pub(crate) display_name: DisplayName,
    pub(crate) password: Password,
}

impl Registration {
    /// Validates every field; the first invalid one is reported.
    pub fn new(username: &str, display_name: &str, password: String) -> AuthResult<Self> {
        Ok(Self {
            username: Username::new(username)?,
            display_name: DisplayName::new(display_name)?,
            password: Password::new(password)?,
        })
    }
}

/// An account created by an administrator with a temporary password.
#[derive(Clone, Debug)]
pub struct NewAccount {
    pub(crate) username: Username,
    pub(crate) display_name: DisplayName,
    pub(crate) password: Password,
    pub(crate) role: Role,
}

impl NewAccount {
    /// Validates every field; a bad password is reported as `temporaryPassword`.
    pub fn new(
        username: &str,
        display_name: &str,
        temporary_password: String,
        role: Role,
    ) -> AuthResult<Self> {
        Ok(Self {
            username: Username::new(username)?,
            display_name: DisplayName::new(display_name)?,
            password: Password::new(temporary_password)
                .map_err(|error| error.with_field("temporaryPassword"))?,
            role,
        })
    }
}

/// An account an administrator invites under OPAQUE (ADR-011): created without a credential,
/// with an [`Enrollment`] the person sets their password with.
#[derive(Clone, Debug)]
pub struct Invitee {
    pub(crate) username: Username,
    pub(crate) display_name: DisplayName,
    pub(crate) role: Role,
}

impl Invitee {
    /// Validates every field.
    pub fn new(username: &str, display_name: &str, role: Role) -> AuthResult<Self> {
        Ok(Self {
            username: Username::new(username)?,
            display_name: DisplayName::new(display_name)?,
            role,
        })
    }
}

/// An administrator's change to an account. Every setter is optional; a password reset also
/// unlocks the account.
#[derive(Clone, Debug, Default)]
pub struct UserChanges {
    pub(crate) patch: UserPatch,
    pub(crate) password: Option<Password>,
}

impl UserChanges {
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn display_name(mut self, display_name: DisplayName) -> Self {
        self.patch.display_name = Some(display_name);
        self
    }

    #[must_use]
    pub fn role(mut self, role: Role) -> Self {
        self.patch.role = Some(role);
        self
    }

    #[must_use]
    pub fn disabled(mut self, disabled: bool) -> Self {
        self.patch.disabled = Some(disabled);
        self
    }

    #[must_use]
    pub fn password(mut self, password: Password) -> Self {
        self.password = Some(password);
        self
    }

    pub fn is_empty(&self) -> bool {
        self.patch.is_empty() && self.password.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::AuthError;

    fn field(error: AuthError) -> String {
        match error {
            AuthError::Validation { field, .. } => field,
            other => panic!("expected a validation error, got {other:?}"),
        }
    }

    #[test]
    fn registration_validates_each_field() {
        assert!(Registration::new("alice", "Alice", "a long password".to_owned()).is_ok());
        let error = Registration::new("a", "Alice", "a long password".to_owned());
        assert_eq!(field(error.expect_err("bad username")), "username");
        let error = Registration::new("alice", " ", "a long password".to_owned());
        assert_eq!(field(error.expect_err("bad name")), "displayName");
        let error = Registration::new("alice", "Alice", "short".to_owned());
        assert_eq!(field(error.expect_err("bad password")), "password");
    }

    #[test]
    fn new_account_reports_the_temporary_password_field() {
        let error = NewAccount::new("bob", "Bob", "short".to_owned(), Role::User);
        assert_eq!(field(error.expect_err("bad password")), "temporaryPassword");
    }

    #[test]
    fn user_changes_start_empty() {
        assert!(UserChanges::new().is_empty());
        assert!(!UserChanges::new().disabled(true).is_empty());
        let password = Password::new("a new long password".to_owned()).expect("valid");
        assert!(!UserChanges::new().password(password).is_empty());
    }
}
