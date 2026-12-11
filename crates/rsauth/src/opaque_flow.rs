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
        &[],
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
            &[]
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
        &[],
    )
    .expect("opens");
    assert_eq!(opened.key(), keys.key());
}
