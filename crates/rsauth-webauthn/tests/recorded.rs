//! `WebAuthnVerifier` against recorded ceremonies that neither this crate nor its tests made
//! (see `tests/fixtures/README.md`):
//!
//! - `w3c-none-es256.json` and `w3c-packed-self-es256.json`: the test vectors of W3C Web
//!   Authentication Level 3, section 16 ("none" attestation, and "packed" self attestation, both
//!   ES256), as reproduced in the `webauthn_rp` crate 0.3.0 (MIT OR Apache-2.0), whose spec
//!   anchors they cite. W3C documents are under the W3C Software and Document License.
//! - `packed-x5c-es256.json`: a "packed" attestation with an X.509 attestation certificate
//!   signed by a separate root, made once with Python's `cryptography` package by
//!   `fixtures/packed_x5c.py`.
//!
//! Each registration must verify, its credential's key must verify the recorded assertion, and
//! changing the origin, the relying party id, the challenge, or one signature byte must fail.

use rsauth_core::values::base64;
use rsauth_core::{Assertion, Attestation, Expectation, PasskeyVerifier, Rejection};
use rsauth_webauthn::WebAuthnVerifier;
use serde_json::Value;

const NONE: &str = include_str!("fixtures/w3c-none-es256.json");
const PACKED_SELF: &str = include_str!("fixtures/w3c-packed-self-es256.json");
const PACKED_X5C: &str = include_str!("fixtures/packed-x5c-es256.json");

/// One recorded registration and assertion.
struct Recorded {
    rp_id: String,
    origins: Vec<String>,
    credential_id: Vec<u8>,
    aaguid: Vec<u8>,
    register_challenge: Vec<u8>,
    attestation: Attestation,
    assert_challenge: Vec<u8>,
    assertion: Assertion,
}

/// The flags each recording carries.
struct Flags {
    registered_uv: bool,
    asserted_uv: bool,
    backup_eligible: bool,
    registered_bs: bool,
    asserted_bs: bool,
    asserted_count: u32,
}

fn text<'a>(value: &'a Value, path: &[&str]) -> &'a str {
    path.iter()
        .fold(value, |value, key| &value[*key])
        .as_str()
        .unwrap_or_else(|| panic!("{path:?} is text"))
}

fn binary(value: &Value, path: &[&str]) -> Vec<u8> {
    base64::decode(text(value, path)).unwrap_or_else(|| panic!("{path:?} is base64url"))
}

fn load(json: &str) -> Recorded {
    let value: Value = serde_json::from_str(json).expect("fixture JSON");
    let credential_id = binary(&value, &["credentialId"]);
    Recorded {
        rp_id: text(&value, &["rpId"]).to_owned(),
        origins: vec![text(&value, &["origin"]).to_owned()],
        aaguid: binary(&value, &["aaguid"]),
        register_challenge: binary(&value, &["registration", "challenge"]),
        attestation: Attestation {
            credential_id: credential_id.clone(),
            client_data: binary(&value, &["registration", "clientDataJSON"]),
            attestation_object: binary(&value, &["registration", "attestationObject"]),
            transports: Vec::new(),
            discoverable: None,
        },
        assert_challenge: binary(&value, &["assertion", "challenge"]),
        assertion: Assertion {
            credential_id: credential_id.clone(),
            client_data: binary(&value, &["assertion", "clientDataJSON"]),
            authenticator_data: binary(&value, &["assertion", "authenticatorData"]),
            signature: binary(&value, &["assertion", "signature"]),
            user_handle: None,
        },
        credential_id,
    }
}

/// Flips the last byte of the `sig` value in an attestation statement.
fn tamper_statement(attestation_object: &[u8]) -> Vec<u8> {
    let key = b"csig";
    let at = attestation_object
        .windows(key.len())
        .position(|window| window == key)
        .expect("a sig key")
        + key.len();
    let (length, start) = match attestation_object[at] {
        head @ 0x40..=0x57 => (usize::from(head - 0x40), at + 1),
        0x58 => (usize::from(attestation_object[at + 1]), at + 2),
        other => panic!("unexpected CBOR head {other:#x}"),
    };
    let mut tampered = attestation_object.to_vec();
    tampered[start + length - 1] ^= 0x01;
    tampered
}

fn check(json: &str, flags: &Flags) {
    let recorded = load(json);
    let verifier = WebAuthnVerifier::new();
    let origins = &recorded.origins;
    let register = Expectation::new(
        &recorded.register_challenge,
        &recorded.rp_id,
        origins,
        false,
    );
    let credential = verifier
        .register(&register, &recorded.attestation)
        .expect("the recorded registration verifies");
    assert_eq!(credential.credential_id, recorded.credential_id);
    assert_eq!(credential.aaguid, recorded.aaguid);
    assert_eq!(credential.sign_count, 0);
    assert_eq!(credential.user_verified, flags.registered_uv);
    assert_eq!(credential.backup_eligible, flags.backup_eligible);
    assert_eq!(credential.backup_state, flags.registered_bs);

    let asserted = Expectation::new(&recorded.assert_challenge, &recorded.rp_id, origins, false);
    let verified = verifier
        .authenticate(&asserted, &recorded.assertion, &credential.public_key)
        .expect("the recorded assertion verifies with the registered key");
    assert_eq!(verified.sign_count, flags.asserted_count);
    assert_eq!(verified.user_verified, flags.asserted_uv);
    assert_eq!(verified.backup_eligible, flags.backup_eligible);
    assert_eq!(verified.backup_state, flags.asserted_bs);
    if !flags.asserted_uv {
        let required = Expectation::new(&recorded.assert_challenge, &recorded.rp_id, origins, true);
        assert_eq!(
            verifier
                .authenticate(&required, &recorded.assertion, &credential.public_key)
                .err(),
            Some(Rejection::Verification)
        );
    }

    // Anything else than what was recorded fails.
    let elsewhere = vec!["https://example.net".to_owned()];
    let refusals = [
        (
            Expectation::new(
                &recorded.register_challenge,
                &recorded.rp_id,
                &elsewhere,
                false,
            ),
            Rejection::Origin,
        ),
        (
            Expectation::new(&recorded.register_challenge, "example.net", origins, false),
            Rejection::RpId,
        ),
        (
            Expectation::new(&recorded.assert_challenge, &recorded.rp_id, origins, false),
            Rejection::Challenge,
        ),
    ];
    for (expected, rejection) in &refusals {
        assert_eq!(
            verifier.register(expected, &recorded.attestation).err(),
            Some(*rejection)
        );
    }
    assert_eq!(
        verifier
            .authenticate(&register, &recorded.assertion, &credential.public_key)
            .err(),
        Some(Rejection::Challenge),
        "the assertion answers its own challenge only"
    );
    let replayed = Assertion {
        client_data: recorded.attestation.client_data.clone(),
        ..recorded.assertion.clone()
    };
    assert_eq!(
        verifier
            .authenticate(&register, &replayed, &credential.public_key)
            .err(),
        Some(Rejection::Type),
        "the registration's client data does not answer an assertion"
    );
    let mut forged = recorded.assertion.clone();
    let last = forged.signature.len() - 1;
    forged.signature[last] ^= 0x01;
    assert_eq!(
        verifier
            .authenticate(&asserted, &forged, &credential.public_key)
            .err(),
        Some(Rejection::Signature)
    );
}

#[test]
fn a_w3c_none_registration_and_assertion_verify() {
    check(
        NONE,
        &Flags {
            registered_uv: false,
            asserted_uv: false,
            backup_eligible: true,
            registered_bs: true,
            asserted_bs: true,
            asserted_count: 0,
        },
    );
}

#[test]
fn a_w3c_packed_self_attestation_and_assertion_verify() {
    check(
        PACKED_SELF,
        &Flags {
            registered_uv: true,
            asserted_uv: false,
            backup_eligible: true,
            registered_bs: true,
            asserted_bs: false,
            asserted_count: 0,
        },
    );
    let recorded = load(PACKED_SELF);
    let tampered = Attestation {
        attestation_object: tamper_statement(&recorded.attestation.attestation_object),
        ..recorded.attestation.clone()
    };
    let expected = Expectation::new(
        &recorded.register_challenge,
        &recorded.rp_id,
        &recorded.origins,
        false,
    );
    assert_eq!(
        WebAuthnVerifier::new().register(&expected, &tampered).err(),
        Some(Rejection::Attestation)
    );
}

#[test]
fn a_packed_attestation_with_a_certificate_verifies() {
    check(
        PACKED_X5C,
        &Flags {
            registered_uv: true,
            asserted_uv: true,
            backup_eligible: false,
            registered_bs: false,
            asserted_bs: false,
            asserted_count: 1,
        },
    );
    let recorded = load(PACKED_X5C);
    let expected = Expectation::new(
        &recorded.register_challenge,
        &recorded.rp_id,
        &recorded.origins,
        false,
    );
    let tampered = Attestation {
        attestation_object: tamper_statement(&recorded.attestation.attestation_object),
        ..recorded.attestation.clone()
    };
    assert_eq!(
        WebAuthnVerifier::new().register(&expected, &tampered).err(),
        Some(Rejection::Attestation)
    );
    // The W3C credential's key does not verify this credential's assertion.
    let other = load(NONE);
    let other_key = WebAuthnVerifier::new()
        .register(
            &Expectation::new(
                &other.register_challenge,
                &other.rp_id,
                &other.origins,
                false,
            ),
            &other.attestation,
        )
        .expect("verifies")
        .public_key;
    let asserted = Expectation::new(
        &recorded.assert_challenge,
        &recorded.rp_id,
        &recorded.origins,
        false,
    );
    assert_eq!(
        WebAuthnVerifier::new()
            .authenticate(&asserted, &recorded.assertion, &other_key)
            .err(),
        Some(Rejection::Signature)
    );
}
