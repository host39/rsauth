//! Core entities to contract DTOs and back. Kept here because neither the core crate nor the
//! contracts crate may know the other.

use rsauth_contracts::{SessionResponse, SignInMethod, SignInResponse, UserResponse, UserRole};
use rsauth_core::{AuthMethod, AuthResult, Role, Session, SessionId, SignedIn, User};

/// The core role for a role sent by a client.
pub(crate) fn to_role(role: UserRole) -> AuthResult<Role> {
    role.as_str().parse()
}

/// The wire role for a core role. A role the contracts do not know yet is shown as the lowest
/// one, which is what clients are told to assume for unknown values.
pub(crate) fn to_user_role(role: Role) -> UserRole {
    UserRole::parse(role.as_str()).unwrap_or(UserRole::User)
}

pub(crate) fn to_user(user: &User) -> UserResponse {
    UserResponse {
        id: user.id.as_uuid(),
        username: user.username.as_str().to_owned(),
        display_name: user.display_name.as_str().to_owned(),
        role: to_user_role(user.role),
        disabled: user.is_disabled(),
        pending: user.is_pending(),
        locked_until: user.lockout.locked_until,
        email: user.verified_email().map(|email| email.as_str().to_owned()),
        created_at: user.created_at,
        updated_at: user.updated_at,
    }
}

/// The wire methods for the enabled ones; a method the contracts do not know yet is left out,
/// as clients are told to skip unknown values.
pub(crate) fn to_methods(methods: &[AuthMethod]) -> Vec<SignInMethod> {
    methods
        .iter()
        .filter_map(|method| SignInMethod::parse(method.as_str()))
        .collect()
}

/// A session of the caller; `current` is the session the request was made with (none for a
/// caller verified by an identity provider's token).
pub(crate) fn to_session(session: &Session, current: Option<SessionId>) -> SessionResponse {
    SessionResponse {
        id: session.id.as_uuid(),
        current: Some(session.id) == current,
        methods: session
            .methods
            .iter()
            .map(|method| method.as_str().to_owned())
            .collect(),
        assurance: session.assurance.as_str().to_owned(),
        created_at: session.created_at,
        last_used_at: session.last_used_at,
        expires_at: session.expires_at,
        user_agent: session.user_agent.clone(),
        ip: session.ip.map(|ip| ip.to_string()),
    }
}

pub(crate) fn to_sign_in(signed: &SignedIn) -> SignInResponse {
    SignInResponse {
        token: signed.token.expose().to_owned(),
        expires_at: signed.session.expires_at,
        user: to_user(&signed.user),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_role_round_trips() {
        for role in Role::ALL {
            assert_eq!(to_role(to_user_role(role)).expect("known role"), role);
        }
        for role in UserRole::ALL {
            assert_eq!(to_user_role(to_role(role).expect("known role")), role);
        }
    }

    #[test]
    fn every_method_has_a_wire_value() {
        let methods = [
            AuthMethod::Password,
            AuthMethod::Microsoft,
            AuthMethod::Oidc,
            AuthMethod::Email,
        ];
        assert_eq!(
            to_methods(&methods),
            [
                SignInMethod::Password,
                SignInMethod::Microsoft,
                SignInMethod::Oidc,
                SignInMethod::Email
            ]
        );
    }
}
