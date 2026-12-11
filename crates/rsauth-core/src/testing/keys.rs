//! `FakeKeys`: a stand-in for the WebAuthn verifier, so core and route tests run ceremonies
//! without cryptography. The real checks (signatures, attestation, origins, relying party id
//! hash) are tested in `rsauth-webauthn`.
//!
//! The fake's formats: a registration's client data is `create:` followed by the challenge (the
//! user verified) or `create-unverified:` (the user not verified) and its attestation object is
//! the public key; an assertion's client data is `get:` followed by
//! the challenge, its authenticator data has the real layout (32 zero bytes where the relying
//! party id hash goes, one flags byte with bit 0 user present, bit 2 user verified, bit 3 backup
//! eligible, and bit 4 backup state, then the signature counter in 4 bytes, big endian), and its
//! signature is the public key itself. The helpers build them.

use crate::entities::{Assertion, Attestation, Expectation, NewCredential, Rejection, Verified};
use crate::ports::PasskeyVerifier;

/// Flag bit: the user was present.
pub const FAKE_PRESENT: u8 = 1;

#[derive(Clone, Copy, Debug, Default)]
pub struct FakeKeys;

impl FakeKeys {
    /// A registration response for `challenge` of a key with this id and public key.
    pub fn attestation(credential_id: &[u8], public_key: &[u8], challenge: &[u8]) -> Attestation {
        Attestation {
            credential_id: credential_id.to_vec(),
            client_data: [b"create:".as_slice(), challenge].concat(),
            attestation_object: public_key.to_vec(),
            transports: vec!["usb".to_owned()],
            discoverable: Some(true),
        }
    }

    /// A registration response as [`FakeKeys::attestation`] whose authenticator did not verify
    /// the user.
    pub fn unverified(credential_id: &[u8], public_key: &[u8], challenge: &[u8]) -> Attestation {
        Attestation {
            client_data: [b"create-unverified:".as_slice(), challenge].concat(),
            ..Self::attestation(credential_id, public_key, challenge)
        }
    }

    /// An assertion for `challenge` of a key with this id and public key, with signature counter
    /// `count` and the user present.
    pub fn assertion(
        credential_id: &[u8],
        public_key: &[u8],
        challenge: &[u8],
        count: u32,
    ) -> Assertion {
        Self::flagged(credential_id, public_key, challenge, count, FAKE_PRESENT)
    }

    /// An assertion as [`FakeKeys::assertion`] with these flags.
    pub fn flagged(
        credential_id: &[u8],
        public_key: &[u8],
        challenge: &[u8],
        count: u32,
        flags: u8,
    ) -> Assertion {
        let mut authenticator_data = vec![0; 32];
        authenticator_data.push(flags);
        authenticator_data.extend_from_slice(&count.to_be_bytes());
        Assertion {
            credential_id: credential_id.to_vec(),
            client_data: [b"get:".as_slice(), challenge].concat(),
            authenticator_data,
            signature: public_key.to_vec(),
            user_handle: None,
        }
    }
}

impl PasskeyVerifier for FakeKeys {
    fn register(
        &self,
        expected: &Expectation<'_>,
        response: &Attestation,
    ) -> Result<NewCredential, Rejection> {
        let (challenge, user_verified) = match response.client_data.strip_prefix(b"create:") {
            Some(challenge) => (challenge, true),
            None => (
                response
                    .client_data
                    .strip_prefix(b"create-unverified:")
                    .ok_or(Rejection::Type)?,
                false,
            ),
        };
        if challenge != expected.challenge {
            return Err(Rejection::Challenge);
        }
        if expected.user_verification && !user_verified {
            return Err(Rejection::Verification);
        }
        if response.attestation_object.is_empty() || response.credential_id.is_empty() {
            return Err(Rejection::Malformed);
        }
        Ok(NewCredential {
            credential_id: response.credential_id.clone(),
            public_key: response.attestation_object.clone(),
            sign_count: 0,
            aaguid: vec![0; 16],
            user_verified,
            backup_eligible: false,
            backup_state: false,
        })
    }

    fn authenticate(
        &self,
        expected: &Expectation<'_>,
        response: &Assertion,
        public_key: &[u8],
    ) -> Result<Verified, Rejection> {
        let challenge = response
            .client_data
            .strip_prefix(b"get:")
            .ok_or(Rejection::Type)?;
        if challenge != expected.challenge {
            return Err(Rejection::Challenge);
        }
        let Some((_, &[flags, a, b, c, d])) = response.authenticator_data.split_first_chunk::<32>()
        else {
            return Err(Rejection::Malformed);
        };
        if flags & FAKE_PRESENT == 0 {
            return Err(Rejection::Presence);
        }
        if expected.user_verification && flags & 4 == 0 {
            return Err(Rejection::Verification);
        }
        if response.signature != public_key {
            return Err(Rejection::Signature);
        }
        Ok(Verified {
            sign_count: u32::from_be_bytes([a, b, c, d]),
            user_verified: flags & 4 != 0,
            backup_eligible: flags & 8 != 0,
            backup_state: flags & 16 != 0,
        })
    }
}
