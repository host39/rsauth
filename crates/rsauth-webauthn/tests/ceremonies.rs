//! `WebAuthnVerifier` against ceremonies a software authenticator makes in the test itself
//! (ECDSA P-256 and Ed25519 keys from ring): `none` and `packed` attestation (self and `x5c`),
//! assertions, and every refusal (origin, relying party id, challenge, type, user presence and
//! verification, signature, credential id, format, algorithm).

use ring::digest::{SHA256, digest};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair};
use rsauth_core::values::base64;
use rsauth_core::{Assertion, Attestation, Expectation, PasskeyVerifier, Rejection};
use rsauth_webauthn::WebAuthnVerifier;

const RP_ID: &str = "example.com";
const ORIGIN: &str = "https://app.example.com";
const UP: u8 = 0x01;
const UV: u8 = 0x04;
const BE: u8 = 0x08;
const BS: u8 = 0x10;
const AT: u8 = 0x40;

// A minimal CBOR writer for the test ceremonies.

fn head(major: u8, value: u64) -> Vec<u8> {
    let major = major << 5;
    match value {
        0..=23 => vec![major | u8::try_from(value).expect("small")],
        24..=0xff => vec![major | 24, u8::try_from(value).expect("byte")],
        0x100..=0xffff => {
            let mut out = vec![major | 25];
            out.extend(u16::try_from(value).expect("short").to_be_bytes());
            out
        }
        _ => {
            let mut out = vec![major | 26];
            out.extend(u32::try_from(value).expect("word").to_be_bytes());
            out
        }
    }
}

fn int(value: i64) -> Vec<u8> {
    if value >= 0 {
        head(0, value.unsigned_abs())
    } else {
        head(1, (-1 - value).unsigned_abs())
    }
}

fn bytes(value: &[u8]) -> Vec<u8> {
    [head(2, value.len() as u64), value.to_vec()].concat()
}

fn text(value: &str) -> Vec<u8> {
    [head(3, value.len() as u64), value.as_bytes().to_vec()].concat()
}

fn map(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut out = head(5, entries.len() as u64);
    for (key, value) in entries {
        out.extend(key);
        out.extend(value);
    }
    out
}

fn array(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = head(4, items.len() as u64);
    for item in items {
        out.extend(item);
    }
    out
}

// A minimal DER writer for the attestation certificate.

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let length = content.len();
    let mut out = vec![tag];
    if length < 0x80 {
        out.push(u8::try_from(length).expect("short"));
    } else {
        let width = u16::try_from(length).expect("fits");
        out.push(0x82);
        out.extend(width.to_be_bytes());
    }
    out.extend(content);
    out
}

/// A certificate carrying `point` (an uncompressed P-256 key) as its subject key. Its own
/// signature is a placeholder: the verifier checks no chain.
fn certificate(point: &[u8]) -> Vec<u8> {
    let ecdsa_sha256 = der(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]);
    let algorithm = der(0x30, &ecdsa_sha256);
    let name = der(
        0x30,
        &der(
            0x31,
            &der(
                0x30,
                &[
                    der(0x06, &[0x55, 0x04, 0x03]),
                    der(0x0c, b"Example Authenticator"),
                ]
                .concat(),
            ),
        ),
    );
    let validity = der(
        0x30,
        &[der(0x17, b"260101000000Z"), der(0x17, b"360101000000Z")].concat(),
    );
    let spki = der(
        0x30,
        &[
            der(
                0x30,
                &[
                    der(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
                    der(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
                ]
                .concat(),
            ),
            der(0x03, &[&[0u8][..], point].concat()),
        ]
        .concat(),
    );
    let tbs = der(
        0x30,
        &[
            der(0xa0, &der(0x02, &[2])),
            der(0x02, &[1]),
            algorithm.clone(),
            name.clone(),
            validity,
            name,
            spki,
        ]
        .concat(),
    );
    der(
        0x30,
        &[tbs, algorithm, der(0x03, &[0, 0x30, 0x00])].concat(),
    )
}

/// A credential key of the software authenticator.
enum Key {
    Es256(EcdsaKeyPair),
    EdDsa(Ed25519KeyPair),
}

impl Key {
    fn es256() -> Self {
        let random = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &random)
            .expect("generated");
        Self::Es256(
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &random)
                .expect("parsed"),
        )
    }

    fn eddsa() -> Self {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect("generated");
        Self::EdDsa(Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("parsed"))
    }

    fn algorithm(&self) -> i64 {
        match self {
            Self::Es256(_) => -7,
            Self::EdDsa(_) => -8,
        }
    }

    fn cose(&self) -> Vec<u8> {
        match self {
            Self::Es256(pair) => {
                let point = pair.public_key().as_ref();
                map(&[
                    (int(1), int(2)),
                    (int(3), int(-7)),
                    (int(-1), int(1)),
                    (int(-2), bytes(&point[1..33])),
                    (int(-3), bytes(&point[33..65])),
                ])
            }
            Self::EdDsa(pair) => map(&[
                (int(1), int(1)),
                (int(3), int(-8)),
                (int(-1), int(6)),
                (int(-2), bytes(pair.public_key().as_ref())),
            ]),
        }
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        match self {
            Self::Es256(pair) => pair
                .sign(&SystemRandom::new(), message)
                .expect("signed")
                .as_ref()
                .to_vec(),
            Self::EdDsa(pair) => pair.sign(message).as_ref().to_vec(),
        }
    }
}

fn client_data(kind: &str, challenge: &[u8], origin: &str) -> Vec<u8> {
    format!(
        r#"{{"type":"{kind}","challenge":"{}","origin":"{origin}","crossOrigin":false}}"#,
        base64::encode(challenge)
    )
    .into_bytes()
}

fn auth_data(rp_id: &str, flags: u8, count: u32, attested: Option<(&[u8], &Key)>) -> Vec<u8> {
    let mut out = digest(&SHA256, rp_id.as_bytes()).as_ref().to_vec();
    out.push(flags | if attested.is_some() { AT } else { 0 });
    out.extend(count.to_be_bytes());
    if let Some((id, key)) = attested {
        out.extend([0x11; 16]);
        out.extend(u16::try_from(id.len()).expect("short").to_be_bytes());
        out.extend(id);
        out.extend(key.cose());
    }
    out
}

const CHALLENGE: [u8; 32] = [42; 32];
const CREDENTIAL: &[u8] = b"credential-id-of-the-test-key";

fn origins() -> Vec<String> {
    vec!["https://example.com".to_owned(), ORIGIN.to_owned()]
}

fn expected(origins: &[String]) -> Expectation<'_> {
    Expectation {
        challenge: &CHALLENGE,
        rp_id: RP_ID,
        origins,
        user_verification: false,
    }
}

/// What the software authenticator may get wrong on purpose.
#[derive(Clone, Copy)]
struct Ceremony<'a> {
    kind: &'a str,
    challenge: &'a [u8],
    origin: &'a str,
    rp_id: &'a str,
    flags: u8,
}

impl Default for Ceremony<'_> {
    fn default() -> Self {
        Self {
            kind: "webauthn.create",
            challenge: &CHALLENGE,
            origin: ORIGIN,
            rp_id: RP_ID,
            flags: UP,
        }
    }
}

/// The statement format of a registration.
enum Format<'a> {
    None,
    SelfPacked,
    X5c(&'a Key),
}

fn register(key: &Key, format: &Format<'_>, ceremony: Ceremony<'_>) -> Attestation {
    let client = client_data(ceremony.kind, ceremony.challenge, ceremony.origin);
    let data = auth_data(ceremony.rp_id, ceremony.flags, 0, Some((CREDENTIAL, key)));
    let signed = [data.as_slice(), digest(&SHA256, &client).as_ref()].concat();
    let (fmt, statement) = match format {
        Format::None => ("none", map(&[])),
        Format::SelfPacked => (
            "packed",
            map(&[
                (text("alg"), int(key.algorithm())),
                (text("sig"), bytes(&key.sign(&signed))),
            ]),
        ),
        Format::X5c(attester) => {
            let Key::Es256(pair) = attester else {
                panic!("the attestation key is ES256");
            };
            let cert = certificate(pair.public_key().as_ref());
            (
                "packed",
                map(&[
                    (text("alg"), int(-7)),
                    (text("sig"), bytes(&attester.sign(&signed))),
                    (text("x5c"), array(&[bytes(&cert)])),
                ]),
            )
        }
    };
    let object = map(&[
        (text("fmt"), text(fmt)),
        (text("attStmt"), statement),
        (text("authData"), bytes(&data)),
    ]);
    Attestation {
        credential_id: CREDENTIAL.to_vec(),
        client_data: client,
        attestation_object: object,
        transports: vec!["usb".to_owned()],
        discoverable: Some(false),
    }
}

fn assert_with(key: &Key, count: u32, ceremony: Ceremony<'_>) -> Assertion {
    let client = client_data(ceremony.kind, ceremony.challenge, ceremony.origin);
    let data = auth_data(ceremony.rp_id, ceremony.flags, count, None);
    let signed = [data.as_slice(), digest(&SHA256, &client).as_ref()].concat();
    Assertion {
        credential_id: CREDENTIAL.to_vec(),
        client_data: client,
        authenticator_data: data,
        signature: key.sign(&signed),
        user_handle: Some(vec![1; 16]),
    }
}

fn get() -> Ceremony<'static> {
    Ceremony {
        kind: "webauthn.get",
        ..Ceremony::default()
    }
}

#[test]
fn registers_with_none_attestation_and_verifies_es256_assertions() {
    let verifier = WebAuthnVerifier::new();
    let origins = origins();
    let key = Key::es256();
    let credential = verifier
        .register(
            &expected(&origins),
            &register(&key, &Format::None, Ceremony::default()),
        )
        .expect("registers");
    assert_eq!(credential.credential_id, CREDENTIAL);
    assert_eq!(credential.public_key, key.cose());
    assert_eq!(credential.aaguid, [0x11; 16]);
    assert_eq!(credential.sign_count, 0);
    assert!(!credential.user_verified && !credential.backup_eligible);
    let verified = verifier
        .authenticate(
            &expected(&origins),
            &assert_with(&key, 3, get()),
            &credential.public_key,
        )
        .expect("verifies");
    assert_eq!(verified.sign_count, 3);
    assert!(!verified.user_verified);
    // User verification and backup flags are reported.
    let flagged = Ceremony {
        flags: UP | UV | BE | BS,
        ..get()
    };
    let verified = verifier
        .authenticate(
            &Expectation {
                user_verification: true,
                ..expected(&origins)
            },
            &assert_with(&key, 4, flagged),
            &credential.public_key,
        )
        .expect("verifies");
    assert!(verified.user_verified && verified.backup_eligible && verified.backup_state);
}

#[test]
fn registers_with_packed_self_attestation_and_verifies_eddsa_assertions() {
    let verifier = WebAuthnVerifier::new();
    let origins = origins();
    let key = Key::eddsa();
    let credential = verifier
        .register(
            &expected(&origins),
            &register(
                &key,
                &Format::SelfPacked,
                Ceremony {
                    flags: UP | UV | BE,
                    ..Ceremony::default()
                },
            ),
        )
        .expect("registers");
    assert!(credential.user_verified && credential.backup_eligible && !credential.backup_state);
    verifier
        .authenticate(
            &expected(&origins),
            &assert_with(&key, 0, get()),
            &credential.public_key,
        )
        .expect("verifies");
    // Self attestation signed with another key than the credential's does not verify.
    let mut forged = register(&key, &Format::SelfPacked, Ceremony::default());
    let data = auth_data(RP_ID, UP, 0, Some((CREDENTIAL, &key)));
    let signed = [
        data.as_slice(),
        digest(&SHA256, &forged.client_data).as_ref(),
    ]
    .concat();
    forged.attestation_object = map(&[
        (text("fmt"), text("packed")),
        (
            text("attStmt"),
            map(&[
                (text("alg"), int(-8)),
                (text("sig"), bytes(&Key::eddsa().sign(&signed))),
            ]),
        ),
        (text("authData"), bytes(&data)),
    ]);
    assert_eq!(
        verifier.register(&expected(&origins), &forged).err(),
        Some(Rejection::Attestation)
    );
}

#[test]
fn registers_with_packed_x5c_attestation() {
    let verifier = WebAuthnVerifier::new();
    let origins = origins();
    let key = Key::es256();
    let attester = Key::es256();
    verifier
        .register(
            &expected(&origins),
            &register(&key, &Format::X5c(&attester), Ceremony::default()),
        )
        .expect("registers");
    // The certificate's key must be the one that signed: here `attester` signs, but the
    // certificate carries another key.
    let mut wrong = register(&key, &Format::X5c(&attester), Ceremony::default());
    let other = Key::es256();
    let client = wrong.client_data.clone();
    let data = auth_data(RP_ID, UP, 0, Some((CREDENTIAL, &key)));
    let signed = [data.as_slice(), digest(&SHA256, &client).as_ref()].concat();
    let Key::Es256(pair) = &other else {
        panic!("ES256");
    };
    wrong.attestation_object = map(&[
        (text("fmt"), text("packed")),
        (
            text("attStmt"),
            map(&[
                (text("alg"), int(-7)),
                (text("sig"), bytes(&attester.sign(&signed))),
                (
                    text("x5c"),
                    array(&[bytes(&certificate(pair.public_key().as_ref()))]),
                ),
            ]),
        ),
        (text("authData"), bytes(&data)),
    ]);
    assert_eq!(
        verifier.register(&expected(&origins), &wrong).err(),
        Some(Rejection::Attestation)
    );
}

#[test]
fn refuses_registrations_that_do_not_match_the_ceremony() {
    let verifier = WebAuthnVerifier::new();
    let origins = origins();
    let key = Key::es256();
    let cases = [
        (
            Ceremony {
                origin: "https://evil.example.org",
                ..Ceremony::default()
            },
            Rejection::Origin,
        ),
        (
            Ceremony {
                rp_id: "example.org",
                ..Ceremony::default()
            },
            Rejection::RpId,
        ),
        (
            Ceremony {
                challenge: &[7; 32],
                ..Ceremony::default()
            },
            Rejection::Challenge,
        ),
        (
            Ceremony {
                kind: "webauthn.get",
                ..Ceremony::default()
            },
            Rejection::Type,
        ),
        (
            Ceremony {
                flags: 0,
                ..Ceremony::default()
            },
            Rejection::Presence,
        ),
    ];
    for (ceremony, rejection) in cases {
        let response = register(&key, &Format::SelfPacked, ceremony);
        assert_eq!(
            verifier.register(&expected(&origins), &response).err(),
            Some(rejection)
        );
    }
    let required = Expectation {
        user_verification: true,
        ..expected(&origins)
    };
    assert_eq!(
        verifier
            .register(
                &required,
                &register(&key, &Format::None, Ceremony::default())
            )
            .err(),
        Some(Rejection::Verification)
    );
    // Another credential id than the attested one.
    let mut renamed = register(&key, &Format::None, Ceremony::default());
    renamed.credential_id = b"another".to_vec();
    assert_eq!(
        verifier.register(&expected(&origins), &renamed).err(),
        Some(Rejection::Credential)
    );
    // A cross-origin frame.
    let mut framed = register(&key, &Format::None, Ceremony::default());
    framed.client_data = format!(
        r#"{{"type":"webauthn.create","challenge":"{}","origin":"{ORIGIN}","crossOrigin":true}}"#,
        base64::encode(&CHALLENGE)
    )
    .into_bytes();
    assert_eq!(
        verifier.register(&expected(&origins), &framed).err(),
        Some(Rejection::Origin)
    );
    // Formats RsAuth does not accept, and a `none` statement that is not empty.
    let none = register(&key, &Format::None, Ceremony::default());
    let data = auth_data(RP_ID, UP, 0, Some((CREDENTIAL, &key)));
    for (fmt, statement) in [
        ("fido-u2f", map(&[])),
        ("none", map(&[(text("alg"), int(-7))])),
        (
            "packed",
            map(&[(text("alg"), int(-8)), (text("sig"), bytes(&[1]))]),
        ),
    ] {
        let response = Attestation {
            attestation_object: map(&[
                (text("fmt"), text(fmt)),
                (text("attStmt"), statement),
                (text("authData"), bytes(&data)),
            ]),
            ..none.clone()
        };
        assert_eq!(
            verifier.register(&expected(&origins), &response).err(),
            Some(Rejection::Attestation),
            "{fmt}"
        );
    }
    // A key of an unsupported algorithm (ES384), and garbage.
    let mut es384 = digest(&SHA256, RP_ID.as_bytes()).as_ref().to_vec();
    es384.extend([UP | AT, 0, 0, 0, 0]);
    es384.extend([0; 16]);
    es384.extend(
        u16::try_from(CREDENTIAL.len())
            .expect("short")
            .to_be_bytes(),
    );
    es384.extend(CREDENTIAL);
    es384.extend(map(&[
        (int(1), int(2)),
        (int(3), int(-35)),
        (int(-1), int(2)),
        (int(-2), bytes(&[1; 48])),
        (int(-3), bytes(&[2; 48])),
    ]));
    let response = Attestation {
        attestation_object: map(&[
            (text("fmt"), text("none")),
            (text("attStmt"), map(&[])),
            (text("authData"), bytes(&es384)),
        ]),
        ..none.clone()
    };
    assert_eq!(
        verifier.register(&expected(&origins), &response).err(),
        Some(Rejection::Algorithm)
    );
    let garbage = Attestation {
        attestation_object: vec![0xff, 0x00],
        ..none.clone()
    };
    assert_eq!(
        verifier.register(&expected(&origins), &garbage).err(),
        Some(Rejection::Malformed)
    );
    let no_client = Attestation {
        client_data: b"{}".to_vec(),
        ..none
    };
    assert_eq!(
        verifier.register(&expected(&origins), &no_client).err(),
        Some(Rejection::Malformed)
    );
}

#[test]
fn refuses_assertions_that_do_not_match_the_ceremony_or_the_key() {
    let verifier = WebAuthnVerifier::new();
    let origins = origins();
    let key = Key::es256();
    let public = key.cose();
    let check = |assertion: &Assertion, public: &[u8]| {
        verifier
            .authenticate(&expected(&origins), assertion, public)
            .err()
    };
    let cases = [
        (
            Ceremony {
                origin: "http://app.example.com",
                ..get()
            },
            Rejection::Origin,
        ),
        (
            Ceremony {
                rp_id: "app.example.com",
                ..get()
            },
            Rejection::RpId,
        ),
        (
            Ceremony {
                challenge: b"replayed from an earlier ceremony",
                ..get()
            },
            Rejection::Challenge,
        ),
        (Ceremony::default(), Rejection::Type),
        (Ceremony { flags: UV, ..get() }, Rejection::Presence),
    ];
    for (ceremony, rejection) in cases {
        assert_eq!(
            check(&assert_with(&key, 1, ceremony), &public),
            Some(rejection)
        );
    }
    // Signed by another key.
    let other = Key::es256();
    assert_eq!(
        check(&assert_with(&other, 1, get()), &public),
        Some(Rejection::Signature)
    );
    // The counter changed after signing.
    let mut tampered = assert_with(&key, 1, get());
    tampered.authenticator_data[36] = 9;
    assert_eq!(check(&tampered, &public), Some(Rejection::Signature));
    // An EdDSA signature checked against an ES256 key, and a stored key that is not COSE.
    let eddsa = Key::eddsa();
    assert_eq!(
        check(&assert_with(&eddsa, 1, get()), &public),
        Some(Rejection::Signature)
    );
    assert_eq!(
        check(&assert_with(&key, 1, get()), b"not a key"),
        Some(Rejection::Algorithm)
    );
    // User verification required but not performed.
    let required = Expectation {
        user_verification: true,
        ..expected(&origins)
    };
    assert_eq!(
        verifier
            .authenticate(&required, &assert_with(&key, 1, get()), &public)
            .err(),
        Some(Rejection::Verification)
    );
}
