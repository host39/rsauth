//! The OPAQUE adapter end to end: the crate's client against its server, fake records, wrong
//! passwords, malformed messages, and a record that `@serenity-kit/opaque` 1.1.0 made in
//! Node.js, which this client must open.

use rsauth_core::OpaqueServer;
use rsauth_core::values::base64;
use rsauth_opaque::{ClientError, Login, Registration, SUITE, Server, generate_setup};

const PASSWORD: &str = "correct horse battery staple";
const IDENTIFIER: &[u8] = b"identifier";

fn setup() -> Vec<u8> {
    let text = generate_setup();
    let encoded = text
        .strip_prefix(&format!("{SUITE}:"))
        .expect("the setup names its suite");
    base64::decode(encoded).expect("base64url")
}

/// Registers `password` and returns the record and the export key.
fn register(server: &Server, setup: &[u8], password: &str) -> (Vec<u8>, Vec<u8>) {
    let (registration, request) = Registration::start(password).expect("starts");
    let response = server
        .register(setup, &request, IDENTIFIER)
        .expect("setup")
        .expect("request parses");
    let registered = registration.finish(password, &response).expect("finishes");
    assert_eq!(
        registered.server_key,
        server.public_key(setup).expect("key")
    );
    let record = server.record(&registered.upload).expect("upload parses");
    (record, registered.export_key.to_vec())
}

/// Runs a login against `record` (or a fake one) and returns the client's result and whether
/// the server accepted the finalization.
fn login(
    server: &Server,
    setup: &[u8],
    record: Option<&[u8]>,
    identifier: &[u8],
    password: &str,
) -> (Result<rsauth_opaque::LoggedIn, ClientError>, usize) {
    let (login, request) = Login::start(password).expect("starts");
    let (state, response) = server
        .start(setup, record, &request, identifier)
        .expect("setup")
        .expect("request parses");
    (
        login.finish(password, &response),
        response.len() + state.len(),
    )
}

#[test]
fn signs_in_with_the_registered_password() {
    let server = Server::new();
    assert_eq!(server.suite(), SUITE);
    let setup = setup();
    assert_eq!(setup.len(), 128);
    let (record, export_key) = register(&server, &setup, PASSWORD);
    let (login, request) = Login::start(PASSWORD).expect("starts");
    let (state, response) = server
        .start(&setup, Some(&record), &request, IDENTIFIER)
        .expect("setup")
        .expect("parses");
    let logged = login.finish(PASSWORD, &response).expect("opens the record");
    assert_eq!(*logged.export_key, export_key, "the same export key");
    assert_eq!(logged.export_key.len(), 64);
    assert!(server.finish(&state, &logged.finalization));
    // A state is bound to its login: another login's finalization fails.
    let (other, request) = Login::start(PASSWORD).expect("starts");
    let (_, response) = server
        .start(&setup, Some(&record), &request, IDENTIFIER)
        .expect("setup")
        .expect("parses");
    let other = other.finish(PASSWORD, &response).expect("opens");
    assert!(!server.finish(&state, &other.finalization));
}

#[test]
fn a_wrong_password_does_not_open_the_record() {
    let server = Server::new();
    let setup = setup();
    let (record, _) = register(&server, &setup, PASSWORD);
    let (result, _) = login(
        &server,
        &setup,
        Some(&record),
        IDENTIFIER,
        "a wrong password",
    );
    assert!(matches!(result, Err(ClientError::Rejected)));
    // Nor does the right password under another identifier (the OPRF key differs).
    let (result, _) = login(&server, &setup, Some(&record), b"another", PASSWORD);
    assert!(matches!(result, Err(ClientError::Rejected)));
    // Nor under another server setup.
    let (result, _) = login(&server, &self::setup(), Some(&record), IDENTIFIER, PASSWORD);
    assert!(matches!(result, Err(ClientError::Rejected)));
}

#[test]
fn a_fake_record_looks_like_a_real_one_and_opens_for_no_password() {
    let server = Server::new();
    let setup = setup();
    let (record, _) = register(&server, &setup, PASSWORD);
    let (_, real) = login(&server, &setup, Some(&record), IDENTIFIER, PASSWORD);
    let (result, fake) = login(&server, &setup, None, b"unknown", PASSWORD);
    assert!(matches!(result, Err(ClientError::Rejected)));
    assert_eq!(real, fake, "the same sizes of response and state");
}

#[test]
fn malformed_messages_and_setups() {
    let server = Server::new();
    let setup = setup();
    assert_eq!(
        server
            .register(&setup, b"short", IDENTIFIER)
            .expect("setup"),
        None
    );
    assert_eq!(server.record(b"short"), None);
    assert_eq!(
        server
            .start(&setup, None, b"short", IDENTIFIER)
            .expect("setup"),
        None
    );
    assert!(!server.finish(b"short", b"short"));
    assert!(server.public_key(&[0; 16]).is_err());
    assert!(
        server
            .start(&setup, Some(b"short"), b"", IDENTIFIER)
            .is_err()
    );
    let (registration, _) = Registration::start(PASSWORD).expect("starts");
    assert!(matches!(
        registration.finish(PASSWORD, b"short"),
        Err(ClientError::Malformed)
    ));
    let (login, _) = Login::start(PASSWORD).expect("starts");
    assert!(matches!(
        login.finish(PASSWORD, b"short"),
        Err(ClientError::Malformed)
    ));
}

#[test]
fn registration_applies_the_password_policy() {
    assert!(matches!(
        Registration::start("short"),
        Err(ClientError::Password(_))
    ));
}

/// Made with `@serenity-kit/opaque` 1.1.0 and its defaults: `server.createSetup()`,
/// `client.startRegistration`, `server.createRegistrationResponse` with the user identifier
/// below, and `client.finishRegistration`.
mod serenity {
    pub const PASSWORD: &str = "correct horse battery staple";
    pub const IDENTIFIER: &str = "fixture-identifier";
    pub const SETUP: &str = "es15Hpdq9JfLjXbvq6P-izay6BqgmF8KeEWaCjNvG38WeGRLhTSnt-oiKo_UJe6Sw9nLMO0jGboCEzDIpl-Pu1islwraQL2UZ3CZuL5ULxU5XrZoyQdD9ayUCgrR8fwMfiwYiYx-i6Z1_-3Oam0bh8bScuJfxwRKdPDpYi-Fuy0";
    pub const RECORD: &str = "ptVPsH99Ur_sZW2OgTc6EUnXgkpivfLgmyM_3NM7uixfz9oCLfRp58ITcntlm5Kf-gI2goG0sY-xO3p6HVyPBmZlpTfTQDEjchdb5Za758oTzleppTVfIaC8sQ4g8oFZ2r-I1uturu9HdamFPclr6msIoEAE4lxH1N0VQEj9m8hiBvICyeR1B4yQj4rKdQHFjNcOGC1ocupZexjJj3b9nTuCWbLVjXqoXnUcDDTKTtFjUB611cHpWtXJIl8UkT8q";
    pub const EXPORT_KEY: &str =
        "scVjPTb7FacKPRjOCm7pSiEXIKP0m83IGtkxq9vKFWW1BwkmGLyVLVM2B80CgB6HgDHJWb1G1dypFTeY_lMZOA";
    pub const SERVER_KEY: &str = "wHlKCdtzoO6Mj5ye5pOFK5ktjnElI1bESfSRBnFzdho";
}

#[test]
fn opens_a_record_that_the_npm_client_made() {
    let server = Server::new();
    let setup = base64::decode(serenity::SETUP).expect("base64url");
    let record = base64::decode(serenity::RECORD).expect("base64url");
    assert_eq!(
        base64::encode(&server.public_key(&setup).expect("parses")),
        serenity::SERVER_KEY
    );
    let (login, request) = Login::start(serenity::PASSWORD).expect("starts");
    let (state, response) = server
        .start(
            &setup,
            Some(&record),
            &request,
            serenity::IDENTIFIER.as_bytes(),
        )
        .expect("setup")
        .expect("parses");
    let logged = login
        .finish(serenity::PASSWORD, &response)
        .expect("the same suite and key stretching");
    assert_eq!(base64::encode(&logged.export_key), serenity::EXPORT_KEY);
    assert_eq!(base64::encode(&logged.server_key), serenity::SERVER_KEY);
    assert!(server.finish(&state, &logged.finalization));
}
