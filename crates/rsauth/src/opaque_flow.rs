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
