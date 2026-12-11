//! `AuthState`: the services the auth routes and the guard run on.

use std::sync::Arc;

use rsauth_core::{
    AdminService, AuthError, AuthMethod, AuthResult, AuthService, EmailService, IpRange,
    MfaService, MicrosoftService, OidcService, OpaqueService, PasswordProtocol, PasswordService,
    RateLimiter, RecoveryService, SessionService, SignupService, VaultService,
};

use crate::guard::Guard;

/// The core services behind the HTTP adapter. The `rsauth` facade builds it; the router
/// applies it as its own state, so it never mixes with the application's state.
#[derive(Clone)]
pub struct AuthState {
    auth: Arc<AuthService>,
    admin: Arc<AdminService>,
    limiter: Arc<RateLimiter>,
    proxies: Arc<[IpRange]>,
}

impl AuthState {
    /// The trusted proxies come from the auth service's configuration.
    pub fn new(
        auth: Arc<AuthService>,
        admin: Arc<AdminService>,
        limiter: Arc<RateLimiter>,
    ) -> Self {
        let proxies = auth.config().trusted_proxies().into();
        Self {
            auth,
            admin,
            limiter,
            proxies,
        }
    }

    pub fn auth(&self) -> &AuthService {
        &self.auth
    }

    pub fn admin(&self) -> &AdminService {
        &self.admin
    }

    /// Password sign-in; `MethodDisabled` while it is off (its routes are not mounted then).
    pub fn password(&self) -> AuthResult<&PasswordService> {
        self.auth
            .password()
            .map(AsRef::as_ref)
            .ok_or(AuthError::MethodDisabled {
                method: AuthMethod::Password.as_str(),
            })
    }

    /// OPAQUE password authentication; `MethodDisabled` while password sign-in is off, and
    /// `ProtocolDisabled` while it runs the classic protocol only (its routes are not mounted
    /// then).
    pub fn opaque(&self) -> AuthResult<&OpaqueService> {
        self.password()?;
        self.auth
            .opaque()
            .map(AsRef::as_ref)
            .ok_or(AuthError::ProtocolDisabled {
                protocol: PasswordProtocol::Classic.as_str(),
            })
    }

    /// Microsoft sign-in; `MethodDisabled` while it is off (its routes are not mounted then).
    pub fn microsoft(&self) -> AuthResult<&MicrosoftService> {
        self.auth
            .microsoft()
            .map(AsRef::as_ref)
            .ok_or(AuthError::MethodDisabled {
                method: AuthMethod::Microsoft.as_str(),
            })
    }

    /// OpenID Connect sign-in; `MethodDisabled` while it is off (its routes are not mounted
    /// then).
    pub fn oidc(&self) -> AuthResult<&OidcService> {
        self.auth
            .oidc()
            .map(AsRef::as_ref)
            .ok_or(AuthError::MethodDisabled {
                method: AuthMethod::Oidc.as_str(),
            })
    }

    /// Email sign-in; `MethodDisabled` while it is off (its routes are not mounted then).
    pub fn email(&self) -> AuthResult<&Arc<EmailService>> {
        self.auth.email().ok_or(AuthError::MethodDisabled {
            method: AuthMethod::Email.as_str(),
        })
    }

    /// Self-signup with administrator approval; `Forbidden` while it is off (its routes are not
    /// mounted then).
    pub fn signup(&self) -> AuthResult<&Arc<SignupService>> {
        self.auth
            .signup()
            .ok_or_else(|| AuthError::forbidden("Self-signup is not enabled on this server."))
    }

    /// Password recovery by email; `Forbidden` while it is off (its routes are not mounted then).
    pub fn recovery(&self) -> AuthResult<&Arc<RecoveryService>> {
        self.auth
            .recovery()
            .ok_or_else(|| AuthError::forbidden("Password recovery is not enabled on this server."))
    }

    /// The end-to-end encryption vault; `Forbidden` while it is off (its routes are not mounted
    /// then).
    pub fn vault(&self) -> AuthResult<&Arc<VaultService>> {
        self.auth.vault().ok_or_else(|| {
            AuthError::forbidden("End-to-end encryption is not enabled on this server.")
        })
    }

    /// Two-factor authentication; `Forbidden` while it is off (its routes are not mounted then).
    pub fn mfa(&self) -> AuthResult<&Arc<MfaService>> {
        self.auth.mfa().ok_or_else(|| {
            AuthError::forbidden("Two-factor authentication is not enabled on this server.")
        })
    }

    /// The sessions of password, OpenID Connect, and email sign-in; `MethodDisabled` while neither is on
    /// (their routes are not mounted then).
    pub fn sessions(&self) -> AuthResult<&SessionService> {
        self.auth
            .session_service()
            .map(AsRef::as_ref)
            .ok_or(AuthError::MethodDisabled {
                method: AuthMethod::Password.as_str(),
            })
    }

    pub fn limiter(&self) -> &RateLimiter {
        &self.limiter
    }

    /// Peers whose `X-Forwarded-For` header is trusted (`AUTH_TRUSTED_PROXIES`).
    pub fn proxies(&self) -> &[IpRange] {
        &self.proxies
    }

    /// A guard layer on these services: `401` unless the request carries a valid bearer token.
    pub fn guard(&self) -> Guard {
        Guard::new(self.auth.clone())
    }
}
