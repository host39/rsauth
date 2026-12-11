//! OPAQUE end to end without any HTTP framework (ADR-011): the facade's Rust client against the
//! real server through `OpaqueService`, over core's in-memory storage. Registration, sign-in,
//! a wrong password, and a password change.

use std::sync::Arc;

use rsauth_core::testing::Fakes;

use crate::opaque::{ClientError, Login, Registration as Client, Server, generate_setup};
use crate::{
    AuthConfig, AuthError, AuthMethod, BuildError, ClientInfo, OpaqueService, Principal, RsAuth,
    SignedIn,
};

const SETUP: &str = "a-long-enough-setup-token";
const PASSWORD: &str = "correct horse battery";
const NEW_PASSWORD: &str = "another long passphrase";

async fn build() -> RsAuth {
    let config = AuthConfig::builder()
        .setup_token(SETUP)
        .opaque_setup(generate_setup())
        .build()
        .expect("valid config");
    let mut ports = Fakes::new().ports();
    ports.opaque = Some(Arc::new(Server::new()));
    RsAuth::builder()
        .ports(ports)
        .config(config)
        .build()
        .await
        .expect("built")
}

fn client() -> ClientInfo {
    ClientInfo::new(
        Some("203.0.113.9".parse().expect("valid")),
        "example-agent/1.0",
    )
}

async fn register(opaque: &OpaqueService, username: &str, password: &str) -> SignedIn {
    let (registration, request) = Client::start(password).expect("starts");
    let step = opaque
        .register_start(username, &request)
        .await
        .expect("answered");
    let registered = registration
        .finish(password, &step.response)
        .expect("finishes");
    assert_eq!(
        crate::base64url::encode(&registered.server_key),
        opaque.server_key()
    );
    opaque
        .register_finish(
            step.token.expose(),
            username,
            Some(SETUP),
            &registered.upload,
            &client(),
        )
        .await
        .expect("registered")
}

/// Signs in with OPAQUE; `Err(None)` when the client finds the password wrong (it then sends
/// nothing, as a browser would).
async fn login(
    opaque: &OpaqueService,
    username: &str,
    password: &str,
) -> Result<SignedIn, Option<AuthError>> {
    let (login, request) = Login::start(password).expect("starts");
    let step = opaque
        .login_start(username, &request, &client())
        .await
        .map_err(Some)?;
    let logged = match login.finish(password, &step.response) {
        Ok(logged) => logged,
        Err(ClientError::Rejected) => return Err(None),
        Err(error) => panic!("client failed: {error}"),
    };
    let outcome = opaque
        .login_finish(step.token.expose(), &logged.finalization, &client())
        .await
        .map_err(Some)?;
    Ok(outcome.session().expect("no second step"))
}

async fn principal(auth: &RsAuth, signed: &SignedIn) -> Principal {
    auth.service()
        .verify(signed.token.expose())
        .await
        .expect("verified")
}

#[tokio::test]
async fn registers_signs_in_and_changes_the_password_with_the_real_protocol() {
    let auth = build().await;
    let opaque = auth.opaque().expect("OPAQUE on");
    let root = register(opaque, "root", PASSWORD).await;
    assert!(root.user.role == crate::Role::Administrator);
    let signed = login(opaque, "root", PASSWORD).await.expect("signs in");
    assert_eq!(signed.user.id, root.user.id);
    assert!(matches!(
        login(opaque, "root", "a wrong password").await,
        Err(None)
    ));
    // Unknown names get a fake record that no password opens.
    assert!(matches!(login(opaque, "nobody", PASSWORD).await, Err(None)));

    // A change proves the current password and registers the new one in one exchange.
    let caller = principal(&auth, &signed).await;
    let (current, credential_request) = Login::start(PASSWORD).expect("starts");
    let (next, registration_request) = Client::start(NEW_PASSWORD).expect("starts");
    let change = opaque
        .change_start(
            &caller,
            &credential_request,
            &registration_request,
            &client(),
        )
        .await
        .expect("answered");
    let proven = current
        .finish(PASSWORD, &change.credential_response)
        .expect("the current password");
    let registered = next
        .finish(NEW_PASSWORD, &change.registration_response)
        .expect("finishes");
    opaque
        .change_finish(
            &caller,
            change.token.expose(),
            &proven.finalization,
            &registered.upload,
            &client(),
        )
        .await
        .expect("changed");
    assert!(matches!(login(opaque, "root", PASSWORD).await, Err(None)));
    login(opaque, "root", NEW_PASSWORD)
        .await
        .expect("the new password");
}

#[tokio::test]
async fn the_builder_needs_storage_and_a_server_for_opaque() {
    let config = AuthConfig::builder()
        .opaque_setup(generate_setup())
        .build()
        .expect("valid config");
    let mut ports = Fakes::new().ports();
    ports.opaque_records = None;
    let error = RsAuth::builder()
        .ports(ports)
        .config(config.clone())
        .build()
        .await
        .expect_err("no storage");
    assert!(matches!(error, BuildError::OpaqueUnavailable { .. }));
    // The feature supplies the server when the ports have none.
    let mut ports = Fakes::new().ports();
    ports.opaque = None;
    let auth = RsAuth::builder()
        .ports(ports)
        .config(config)
        .build()
        .await
        .expect("the built-in server");
    assert_eq!(
        auth.opaque().expect("OPAQUE on").suite(),
        crate::opaque::SUITE
    );
    // Password sign-in needs an OPAQUE setup, and without the method there is no OPAQUE
    // service at all.
    assert!(AuthConfig::builder().build().is_err());
    let others = AuthConfig::builder()
        .methods(vec![AuthMethod::Microsoft])
        .microsoft(
            crate::MicrosoftConfig::builder(
                rsauth_core::testing::FAKE_TENANT,
                "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            )
            .build()
            .expect("valid"),
        )
        .build()
        .expect("valid config");
    let auth = RsAuth::builder()
        .ports(Fakes::new().ports())
        .config(others)
        .build()
        .await
        .expect("built");
    assert!(auth.opaque().is_none());
}

/// A vault password slot (ADR-016) with the real protocol: the export key of the registration
/// and of every sign-in is the same, a password change gives a new one, the slot made with the
/// old one is stale (by the server's hint and by its wrap) until the client rewraps it with the
/// key the change gave, and the next sign-in opens it.
#[cfg(feature = "vault")]
#[tokio::test]
async fn a_password_vault_slot_follows_the_password() {
    use crate::vault::{Header, Keys, RecoveryKey, Secret, Slot, VaultError, new_id, unlock};
    use crate::{NewVault, SlotInput, Vault, VaultChange};

    fn input(slot: &Slot) -> SlotInput {
        let input = SlotInput::new(
            slot.id.clone(),
            slot.kind.as_str(),
            slot.scheme.clone(),
            slot.label.clone(),
            slot.wrap.clone(),
        );
        match &slot.salt {
            Some(salt) => input.password(salt.clone()),
            None => input,
        }
    }
    fn header(vault: &Vault) -> Header {
        let slots = vault
            .slots
            .iter()
            .map(|slot| Slot {
                id: slot.id.to_string(),
                kind: serde_json::from_value(serde_json::json!(slot.kind.as_str())).expect("kind"),
                scheme: slot.scheme.as_str().to_owned(),
                label: slot.label.as_str().to_owned(),
                wrap: slot.wrap.as_str().to_owned(),
                kdf: None,
                prf_salt: None,
                credential_id: None,
                rp_id: None,
                salt: slot.salt.as_ref().map(|salt| salt.as_str().to_owned()),
                stale: slot.stale,
            })
            .collect();
        Header {
            scheme: vault.scheme.as_str().to_owned(),
            kid: vault.kid.as_str().to_owned(),
            epoch: vault.epoch,
            verifier: vault.verifier.as_str().to_owned(),
            seal: vault.seal.as_str().to_owned(),
            slots,
        }
    }
    // Test randomness: a counter stream, never for real keys.
    let mut counter = 0u8;
    let mut random = move |bytes: &mut [u8]| {
        for byte in bytes {
            counter = counter.wrapping_add(1);
            *byte = counter;
        }
    };

    let config = AuthConfig::builder()
        .setup_token(SETUP)
        .opaque_setup(generate_setup())
        .vault(true)
        .build()
        .expect("valid config");
    let mut ports = Fakes::new()
        .ports()
        .digest(Arc::new(crate::ports::ShaDigest));
    ports.opaque = Some(Arc::new(Server::new()));
    let auth = RsAuth::builder()
        .ports(ports)
        .config(config)
        .build()
        .await
        .expect("built");
    let opaque = auth.opaque().expect("OPAQUE on");
    let service = auth.vault().expect("vault on");

    // Registration gives the export key; the sign-in gives the same one.
    let (registration, request) = Client::start(PASSWORD).expect("starts");
    let step = opaque
        .register_start("root", &request)
        .await
        .expect("answered");
    let registered = registration
        .finish(PASSWORD, &step.response)
        .expect("finishes");
    let signed = opaque
        .register_finish(
            step.token.expose(),
            "root",
            Some(SETUP),
            &registered.upload,
            &client(),
        )
        .await
        .expect("registered");
    let caller = principal(&auth, &signed).await;
    let (started, request) = Login::start(PASSWORD).expect("starts");
    let step = opaque
        .login_start("root", &request, &client())
        .await
        .expect("answered");
    let logged = started.finish(PASSWORD, &step.response).expect("finishes");
    assert_eq!(*logged.export_key, *registered.export_key);
    assert_eq!(
        logged.export_key.len(),
        crate::vault::password::EXPORT_KEY_BYTES
    );

    let keys = Keys::generate(&mut random);
    let (recovery_id, password_id) = (new_id(&mut random), new_id(&mut random));
    let recovery = RecoveryKey::generate(&mut random);
    let slots = vec![
        keys.recovery(&mut random, &recovery_id, "Paper", &recovery)
            .expect("slot"),
        keys.password(&mut random, &password_id, "Password", &logged.export_key)
            .expect("slot"),
    ];
    let request = keys.create(slots, 1).expect("request");
    let vault = service
        .create(
            &caller,
            NewVault::new(
                request.scheme.clone(),
                request.kid.clone(),
                request.verifier.clone(),
                request.seal.clone(),
                request.slots.iter().map(input).collect(),
            ),
        )
        .await
        .expect("created");
    let stored = header(&vault);
    assert!(!stored.password().expect("slot").stale);
    unlock(
        &stored,
        &password_id,
        &Secret::Password(&logged.export_key),
        Some(1),
    )
    .expect("opens");

    // A password change proves the old password and registers the new one.
    let (current, credential_request) = Login::start(PASSWORD).expect("starts");
    let (next, registration_request) = Client::start(NEW_PASSWORD).expect("starts");
    let change = opaque
        .change_start(
            &caller,
            &credential_request,
            &registration_request,
            &client(),
        )
        .await
        .expect("answered");
    let proven = current
        .finish(PASSWORD, &change.credential_response)
        .expect("the current password");
    let renewed = next
        .finish(NEW_PASSWORD, &change.registration_response)
        .expect("finishes");
    assert_eq!(*proven.export_key, *registered.export_key);
    assert_ne!(*renewed.export_key, *registered.export_key);
    opaque
        .change_finish(
            &caller,
            change.token.expose(),
            &proven.finalization,
            &renewed.upload,
            &client(),
        )
        .await
        .expect("changed");

    // Until the client rewraps the slot, it is stale.
    let read = header(&service.get(&caller).await.expect("read"));
    assert!(read.password().expect("slot").stale);
    assert_eq!(
        unlock(
            &read,
            &password_id,
            &Secret::Password(&renewed.export_key),
            Some(1),
        )
        .err(),
        Some(VaultError::StalePassword)
    );
    let rewrapped = keys
        .password(&mut random, &password_id, "Password", &renewed.export_key)
        .expect("slot");
    let (request, expected) = keys
        .change(&read, Some(1))
        .replace(rewrapped)
        .finish()
        .expect("change");
    let mut patch = VaultChange::new(request.epoch, request.proof.clone(), request.seal.clone());
    for slot in &request.replace {
        patch = patch.replace(input(slot));
    }
    let changed = header(&service.change(&caller, patch).await.expect("changed"));
    assert_eq!(changed, expected);

    // The next sign-in with the new password opens it.
    let signed = login(opaque, "root", NEW_PASSWORD).await.expect("signs in");
    assert_eq!(signed.user.id, caller.user_id);
    let (started, request) = Login::start(NEW_PASSWORD).expect("starts");
    let step = opaque
        .login_start("root", &request, &client())
        .await
        .expect("answered");
    let logged = started
        .finish(NEW_PASSWORD, &step.response)
        .expect("finishes");
    let opened = unlock(
        &changed,
        &password_id,
        &Secret::Password(&logged.export_key),
        Some(2),
    )
    .expect("opens");
    assert_eq!(opened.key(), keys.key());
}

/// The services over `fakes` with `setup` as the OPAQUE setup and `previous` as the previous one.
async fn restart(fakes: &Fakes, setup: &str, previous: Option<&str>) -> Result<RsAuth, BuildError> {
    let mut config = AuthConfig::builder()
        .setup_token(SETUP)
        .registration(crate::Signups::Open)
        .opaque_setup(setup);
    if let Some(previous) = previous {
        config = config.opaque_previous(previous);
    }
    let mut ports = fakes.ports();
    ports.opaque = Some(Arc::new(Server::new()));
    RsAuth::builder()
        .ports(ports)
        .config(config.build().expect("valid config"))
        .build()
        .await
}

/// Signs in with the real protocol and answers the sign-in, the client's result, and the
/// server's answer.
async fn prove(
    opaque: &OpaqueService,
    username: &str,
    password: &str,
) -> (crate::OpaqueSignIn, crate::opaque::LoggedIn) {
    let (login, request) = Login::start(password).expect("starts");
    let step = opaque
        .login_start(username, &request, &client())
        .await
        .expect("answered");
    let logged = login
        .finish(password, &step.response)
        .expect("the password");
    let proven = opaque
        .login_finish(step.token.expose(), &logged.finalization, &client())
        .await
        .expect("signs in");
    (proven, logged)
}

/// A rotation of the server setup (ADR-017) with the real protocol: a record under the previous
/// setup signs in with it (the same export key as before), the client registers the same
/// password under the current setup with the rekey token, which gives a new export key and the
/// current server key, and once the previous setup is gone the moved record still signs in
/// while one left behind gets the fake answer.
#[tokio::test]
async fn a_rotated_setup_moves_records_with_the_real_protocol() {
    let fakes = Fakes::new();
    let (old, new) = (generate_setup(), generate_setup());
    let before = restart(&fakes, &old, None).await.expect("built");
    let opaque = before.opaque().expect("OPAQUE on");
    register(opaque, "root", PASSWORD).await;
    let (_, first) = prove(opaque, "root", PASSWORD).await;
    register(opaque, "later", PASSWORD).await;

    let during = restart(&fakes, &new, Some(&old)).await.expect("built");
    let opaque = during.opaque().expect("OPAQUE on");
    let (proven, logged) = prove(opaque, "root", PASSWORD).await;
    assert_eq!(
        logged.export_key, first.export_key,
        "the previous setup answers"
    );
    assert_eq!(
        Some(crate::base64url::encode(&logged.server_key).as_str()),
        opaque.previous_key()
    );
    let rekey = proven.rekey.clone().expect("asked to register again");
    let signed = proven.session().expect("no second step");
    let caller = principal(&during, &signed).await;
    let (registration, request) = Client::start(PASSWORD).expect("starts");
    let step = opaque
        .rekey_start(&caller, rekey.expose(), &request)
        .await
        .expect("answered");
    let registered = registration
        .finish(PASSWORD, &step.response)
        .expect("finishes");
    assert_eq!(
        crate::base64url::encode(&registered.server_key),
        opaque.server_key()
    );
    assert_ne!(registered.export_key, first.export_key, "a new export key");
    opaque
        .rekey_finish(&caller, step.token.expose(), &registered.upload)
        .await
        .expect("moved");
    let (again, logged) = prove(opaque, "root", PASSWORD).await;
    assert!(again.rekey.is_none());
    assert_eq!(logged.export_key, registered.export_key);
    assert!(matches!(
        login(opaque, "root", "a wrong password").await,
        Err(None)
    ));

    let after = restart(&fakes, &new, None).await.expect("built");
    let opaque = after.opaque().expect("OPAQUE on");
    login(opaque, "root", PASSWORD).await.expect("moved before");
    assert!(
        matches!(login(opaque, "later", PASSWORD).await, Err(None)),
        "left behind: the fake answer"
    );
}

#[tokio::test]
async fn a_previous_setup_must_be_a_readable_other_one() {
    let fakes = Fakes::new();
    let setup = generate_setup();
    // The same setup again is refused by the configuration.
    let same = AuthConfig::builder()
        .opaque_setup(&setup)
        .opaque_previous(&setup)
        .build()
        .expect_err("the same setup");
    assert_eq!(same.fields, ["AUTH_OPAQUE_SETUP_PREVIOUS"]);
    // Bytes the server cannot read as a setup fail at startup.
    let unreadable = format!(
        "{}:{}",
        crate::opaque::SUITE,
        crate::base64url::encode(&[7; 64])
    );
    assert!(
        restart(&fakes, &setup, Some(&unreadable)).await.is_err(),
        "an unreadable previous setup"
    );
    assert!(
        restart(&fakes, &setup, Some(&generate_setup()))
            .await
            .is_ok()
    );
}

/// A setup names its suite (ADR-018): one of another suite than the server runs is refused at
/// startup, as the current setup and as the previous one, so a second suite never reads the
/// first one's setup.
#[tokio::test]
async fn a_setup_of_another_suite_is_refused_at_startup() {
    let fakes = Fakes::new();
    let setup = generate_setup();
    let (_, encoded) = setup.split_once(':').expect("named");
    let other = format!("opaque-v2:{encoded}");
    let previous = generate_setup();
    let (_, previous) = previous.split_once(':').expect("named");
    let previous = format!("opaque-v2:{previous}");
    for (current, before) in [
        (other.as_str(), None),
        (setup.as_str(), Some(previous.as_str())),
    ] {
        let error = restart(&fakes, current, before)
            .await
            .expect_err("another suite");
        assert!(
            error.to_string().contains("rsauth.opaque.suite-mismatch"),
            "{error}"
        );
    }
    // A setup without its suite does not even configure.
    assert_eq!(
        AuthConfig::builder()
            .opaque_setup(encoded)
            .build()
            .expect_err("no suite")
            .fields,
        ["AUTH_OPAQUE_SETUP"]
    );
    assert!(restart(&fakes, &setup, None).await.is_ok());
}
