//! `WebAuthnVerifier`: the `PasskeyVerifier` port on the parsers of this crate and ring.

use ring::digest::{SHA256, digest};
use rsauth_core::{
    Assertion, Attestation, Expectation, NewCredential, PasskeyVerifier, Rejection, Verified,
};

use crate::attestation::AttestationObject;
use crate::client::ClientData;
use crate::cose::PublicKey;
use crate::data::{AuthenticatorData, BACKUP_ELIGIBLE, BACKUP_STATE, DataError, PRESENT, VERIFIED};

/// Checks security key and passkey ceremonies (WebAuthn Level 3, sections 7.1 and 7.2). Holds no
/// state: the expectation (challenge, relying party, user verification) comes with each call.
#[derive(Clone, Copy, Debug, Default)]
pub struct WebAuthnVerifier;

impl WebAuthnVerifier {
    pub fn new() -> Self {
        Self
    }
}

/// Checks the client data against the ceremony and returns its SHA-256 hash.
fn client(expected: &Expectation<'_>, bytes: &[u8], kind: &str) -> Result<Vec<u8>, Rejection> {
    let data = ClientData::parse(bytes).ok_or(Rejection::Malformed)?;
    if data.kind != kind {
        return Err(Rejection::Type);
    }
    if data.challenge != expected.challenge {
        return Err(Rejection::Challenge);
    }
    if data.cross_origin || !expected.origins.contains(&data.origin) {
        return Err(Rejection::Origin);
    }
    Ok(digest(&SHA256, bytes).as_ref().to_vec())
}

/// Checks the relying party id hash and the flags of authenticator data.
fn flags(expected: &Expectation<'_>, data: &AuthenticatorData) -> Result<(), Rejection> {
    if data.rp_id_hash.as_slice() != digest(&SHA256, expected.rp_id.as_bytes()).as_ref() {
        return Err(Rejection::RpId);
    }
    if !data.has(PRESENT) {
        return Err(Rejection::Presence);
    }
    if expected.user_verification && !data.has(VERIFIED) {
        return Err(Rejection::Verification);
    }
    Ok(())
}

fn data_error(error: DataError) -> Rejection {
    match error {
        DataError::Malformed => Rejection::Malformed,
        DataError::Algorithm => Rejection::Algorithm,
    }
}

impl PasskeyVerifier for WebAuthnVerifier {
    fn register(
        &self,
        expected: &Expectation<'_>,
        response: &Attestation,
    ) -> Result<NewCredential, Rejection> {
        let client_hash = client(expected, &response.client_data, "webauthn.create")?;
        let object =
            AttestationObject::parse(&response.attestation_object).ok_or(Rejection::Malformed)?;
        let data = AuthenticatorData::parse(&object.auth_data).map_err(data_error)?;
        flags(expected, &data)?;
        let credential = data.credential.as_ref().ok_or(Rejection::Malformed)?;
        if credential.id != response.credential_id {
            return Err(Rejection::Credential);
        }
        object.verify(credential, &client_hash)?;
        Ok(NewCredential {
            credential_id: credential.id.clone(),
            public_key: credential.public_key.clone(),
            sign_count: data.sign_count,
            aaguid: credential.aaguid.clone(),
            user_verified: data.has(VERIFIED),
            backup_eligible: data.has(BACKUP_ELIGIBLE),
            backup_state: data.has(BACKUP_STATE),
        })
    }

    fn authenticate(
        &self,
        expected: &Expectation<'_>,
        response: &Assertion,
        public_key: &[u8],
    ) -> Result<Verified, Rejection> {
        let client_hash = client(expected, &response.client_data, "webauthn.get")?;
        let data = AuthenticatorData::parse(&response.authenticator_data).map_err(data_error)?;
        if data.credential.is_some() {
            return Err(Rejection::Malformed);
        }
        flags(expected, &data)?;
        let key = PublicKey::decode(public_key).ok_or(Rejection::Algorithm)?;
        let message = [response.authenticator_data.as_slice(), &client_hash].concat();
        if !key.verify(&message, &response.signature) {
            return Err(Rejection::Signature);
        }
        Ok(Verified {
            sign_count: data.sign_count,
            user_verified: data.has(VERIFIED),
            backup_eligible: data.has(BACKUP_ELIGIBLE),
            backup_state: data.has(BACKUP_STATE),
        })
    }
}
