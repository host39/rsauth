//! Core entities to contract DTOs and back. Kept here because neither the core crate nor the
//! contracts crate may know the other.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use rsauth_contracts::{
    DetailsResponse, EnrollmentResponse, MfaChallengeResponse, MfaFactor, MfaStatus,
    MfaSummaryResponse, SessionResponse, SignInMethod, SignInResponse, UserResponse, UserRole,
};
use rsauth_core::{
    AuthError, AuthMethod, AuthResult, Enrollment, FactorKind, MfaStep, MfaSummary, OpaqueSignIn,
    Role, Session, SessionId, SessionToken, SignIn, SignedIn, User,
};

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
        mfa: None,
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
        rekey: None,
    }
}

/// An enrollment an administrator handed out, with its token (shown once).
pub(crate) fn to_enrollment(enrollment: &Enrollment) -> EnrollmentResponse {
    EnrollmentResponse {
        user: to_user(&enrollment.user),
        enrollment: enrollment.token.expose().to_owned(),
        expires_at: enrollment.expires_at,
    }
}

/// The wire kinds of second factors; a kind the contracts do not know yet is left out.
pub(crate) fn to_factors(kinds: &[FactorKind]) -> Vec<MfaFactor> {
    kinds
        .iter()
        .filter_map(|kind| MfaFactor::parse(kind.as_str()))
        .collect()
}

pub(crate) fn to_summary(summary: &MfaSummary) -> MfaSummaryResponse {
    MfaSummaryResponse {
        factors: to_factors(&summary.factors),
        recovery_codes: summary.recovery_codes,
        required: summary.required,
    }
}

fn to_challenge(status: MfaStatus, step: &MfaStep) -> MfaChallengeResponse {
    MfaChallengeResponse {
        status,
        challenge: step.challenge.expose().to_owned(),
        factors: to_factors(&step.factors),
        expires_at: step.expires_at,
        rekey: None,
    }
}

/// The answer to a correct first factor: `200` with the session, or `202` with the second step
/// the account needs (ADR-008). Only accounts with two-factor authentication ever see `202`.
pub(crate) fn to_outcome(outcome: SignIn) -> AuthResult<Response> {
    respond(outcome, None)
}

/// The answer to a proven OPAQUE password: as [`to_outcome`], with the rekey token of a record
/// under the previous server setup (ADR-017) in either body.
pub(crate) fn to_password(signed: OpaqueSignIn) -> AuthResult<Response> {
    respond(signed.outcome, signed.rekey.as_ref())
}

fn respond(outcome: SignIn, rekey: Option<&SessionToken>) -> AuthResult<Response> {
    let rekey = rekey.map(|token| token.expose().to_owned());
    let challenge = |status, step: &MfaStep| {
        let data = MfaChallengeResponse {
            rekey: rekey.clone(),
            ..to_challenge(status, step)
        };
        (StatusCode::ACCEPTED, Json(DetailsResponse { data })).into_response()
    };
    match outcome {
        SignIn::Session(signed) => {
            let data = SignInResponse {
                rekey: rekey.clone(),
                ..to_sign_in(&signed)
            };
            Ok(Json(DetailsResponse { data }).into_response())
        }
        SignIn::MfaRequired(step) => Ok(challenge(MfaStatus::MfaRequired, &step)),
        SignIn::EnrollmentRequired(step) => Ok(challenge(MfaStatus::MfaEnrollmentRequired, &step)),
        // An outcome a newer core adds before this adapter knows it.
        _ => Err(AuthError::internal(
            "rsauth.http.sign-in-outcome-unknown",
            "the sign-in answered an outcome this adapter does not know",
        )),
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
            to_factors(&[
                FactorKind::Totp,
                FactorKind::WebAuthn,
                FactorKind::RecoveryCode
            ]),
            [
                MfaFactor::Totp,
                MfaFactor::WebAuthn,
                MfaFactor::RecoveryCode
            ]
        );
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
