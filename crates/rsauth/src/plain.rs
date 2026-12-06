//! The functions-first flow without any HTTP framework, over core's in-memory fakes: what an
//! application on another framework does by hand. These tests build without the `axum` feature.

use std::net::IpAddr;

use rsauth_core::testing::Fakes;

use crate::{
    AuthConfig, AuthError, ClientInfo, IpRange, Registration, Role, RsAuth, bearer, client_ip,
};

const SETUP: &str = "a-long-enough-setup-token";
const TEST_SECRET: &str = "Zq4Hk1Vb9zR7mT2xW8pL3nC6yF0dJ5sGa";
const PASSWORD: &str = "correct horse battery";

async fn build() -> RsAuth {
    let config = AuthConfig::builder()
        .setup_token(SETUP)
        .rate_limit_per_minute(1)
        .trusted_proxies(vec!["10.0.0.0/8".parse::<IpRange>().expect("valid range")])
        .build()
        .expect("valid config");
    RsAuth::builder()
        .ports(Fakes::new().ports())
        .config(config)
        .build()
        .await
        .expect("built")
}

fn ip(value: &str) -> IpAddr {
    value.parse().expect("valid address")
}

#[tokio::test]
async fn registers_signs_in_verifies_and_signs_out_without_a_framework() {
    let auth = build().await;
    // A request through a trusted proxy: the client is the nearest untrusted hop.
    let address = client_ip(
        Some(ip("10.0.0.1")),
        ["198.51.100.7"],
        auth.config().trusted_proxies(),
    );
    assert_eq!(address, Some(ip("198.51.100.7")));
    let client = ClientInfo::new(address, "example-agent/1.0");

    let password = auth.password().expect("password sign-in is on by default");
    let registration = Registration::new("root", "Root", PASSWORD.to_owned()).expect("valid");
    password
        .register(registration, Some(SETUP), &client)
        .await
        .expect("first account");
    let signed = password
        .login("root", PASSWORD.to_owned(), &client)
        .await
        .expect("signed in");

    let header = format!("Bearer {}", signed.token.expose());
    let token = bearer(&header).expect("a bearer token");
    let principal = auth.service().verify(token).await.expect("verified");
    assert_eq!(principal.username.as_str(), "root");
    principal
        .require(Role::Administrator)
        .expect("the first account administers");

    password.logout(&principal).await.expect("signed out");
    let error = auth.service().verify(token).await.expect_err("revoked");
    assert!(matches!(error, AuthError::Unauthorized));
    assert_eq!(error.status(), 401);
    assert_eq!(error.code(), "UNAUTHORIZED");
}

#[tokio::test]
async fn the_limiter_answers_429_with_a_wait() {
    let auth = build().await;
    let client = Some(ip("203.0.113.9"));
    auth.limiter().check(client).expect("first request");
    let error = auth.limiter().check(client).expect_err("over the limit");
    assert_eq!(error.status(), 429);
    assert!(error.retry_after_secs().is_some_and(|secs| secs > 0));
    assert_eq!(error.public_message(), error.to_string());
}

/// OpenID Connect sign-in without a framework: the ID token for a session, then the session
/// token on every request. Without the `oidc` feature the builder refuses the method unless the
/// ports bring a verifier.
#[tokio::test]
async fn exchanges_an_oidc_id_token_without_a_framework() {
    use rsauth_core::testing::{FAKE_ISSUER, FakeVerifier};

    use crate::ports::Ports;
    use crate::{AuthMethod, BuildError, OidcConfig};

    let config = || {
        AuthConfig::builder()
            .methods(vec![AuthMethod::Oidc])
            .oidc(
                OidcConfig::builder(FAKE_ISSUER, "my-app")
                    .build()
                    .expect("valid"),
            )
            .setup_token(SETUP)
            .build()
            .expect("valid config")
    };
    let fakes = Fakes::new();
    fakes.oidc.accept(
        "id.jane",
        FakeVerifier::openid("sub-jane", Some("jane"), None, "nonce-1"),
    );
    let auth = RsAuth::builder()
        .ports(fakes.ports())
        .config(config())
        .build()
        .await
        .expect("built");
    assert!(auth.password().is_none());
    let client = ClientInfo::new(Some(ip("203.0.113.9")), "example-agent/1.0");
    let signed = auth
        .oidc()
        .expect("oidc sign-in")
        .sign_in("id.jane", "nonce-1", &client)
        .await
        .expect("signed in");
    let header = format!("Bearer {}", signed.token.expose());
    let principal = auth
        .service()
        .identify(bearer(&header).expect("bearer"))
        .await
        .expect("session");
    assert!(principal.pending);
    auth.sessions()
        .expect("sessions")
        .logout(&principal)
        .await
        .expect("signed out");

    // Ports without a verifier: the feature builds the HTTPS one, or the build fails.
    let bare = Ports::new(
        fakes.store.clone(),
        fakes.store.clone(),
        fakes.hasher.clone(),
        fakes.tokens.clone(),
        fakes.clock.clone(),
    )
    .identities(fakes.store.clone());
    // Without a shared record of exchanged ID tokens, the method cannot run.
    let unrecorded = RsAuth::builder()
        .ports(bare.clone())
        .config(config())
        .build()
        .await;
    assert!(matches!(
        unrecorded.err(),
        Some(BuildError::MethodUnavailable { method: "oidc", .. })
    ));
    let bare = bare.replays(fakes.store.clone());
    let built = RsAuth::builder().ports(bare).config(config()).build().await;
    if cfg!(feature = "oidc") {
        assert!(built.expect("built").oidc().is_some());
    } else {
        assert!(matches!(
            built.err(),
            Some(BuildError::MethodUnavailable { method: "oidc", .. })
        ));
    }
}

/// Email sign-in without a framework: start, answer, deliver, then redeem the mailed code for
/// a session. The builder refuses the method without a mailer.
#[tokio::test]
async fn signs_in_by_email_without_a_framework() {
    use std::sync::Arc;

    use crate::ports::Ports;
    use crate::{AuthMethod, BuildError, EmailAccounts, EmailConfig};
    use rsauth_core::testing::FakeMailer;

    let config = || {
        AuthConfig::builder()
            .methods(vec![AuthMethod::Email])
            .email(
                EmailConfig::builder("https://app.example/auth/email", TEST_SECRET)
                    .new_accounts(EmailAccounts::Open)
                    .build()
                    .expect("valid"),
            )
            .setup_token(SETUP)
            .build()
            .expect("valid config")
    };
    let fakes = Fakes::new();
    let bare = || {
        Ports::new(
            fakes.store.clone(),
            fakes.store.clone(),
            fakes.hasher.clone(),
            fakes.tokens.clone(),
            fakes.clock.clone(),
        )
        .emails(fakes.store.clone())
    };
    let built = RsAuth::builder()
        .ports(bare())
        .config(config())
        .build()
        .await;
    assert!(matches!(
        built.err(),
        Some(BuildError::MethodUnavailable {
            method: "email",
            ..
        })
    ));
    let mailer = Arc::new(FakeMailer::new());
    let auth = RsAuth::builder()
        .ports(bare())
        .mailer(mailer.clone())
        .config(config())
        .build()
        .await
        .expect("built");
    let email = auth.email().expect("email sign-in");
    let client = ClientInfo::new(Some(ip("203.0.113.9")), "example-agent/1.0");
    let delivery = email.start("jane@example.com", &client).expect("started");
    // Answer the client here, then deliver (in a server: `tokio::spawn(delivery.send())`).
    delivery.send().await.expect("delivered");
    let mail = mailer.last("jane@example.com").expect("mailed");
    let signed = email
        .verify_code("jane@example.com", mail.code(), &client)
        .await
        .expect("signed in");
    let header = format!("Bearer {}", signed.token.expose());
    let principal = auth
        .service()
        .verify(bearer(&header).expect("bearer"))
        .await
        .expect("session");
    assert_eq!(principal.method, AuthMethod::Email);
}

#[tokio::test]
async fn the_vault_runs_only_while_it_is_on() {
    let auth = build().await;
    assert!(auth.vault().is_none(), "off by default");
    let config = AuthConfig::builder()
        .setup_token(SETUP)
        .vault(true)
        .build()
        .expect("valid config");
    let auth = RsAuth::builder()
        .ports(Fakes::new().ports())
        .config(config.clone())
        .build()
        .await
        .expect("built");
    let vault = auth.vault().expect("vault on");
    assert_eq!(
        vault.status(crate::UserId::generate()).await.expect("read"),
        None
    );
    let mut ports = Fakes::new().ports();
    ports.vaults = None;
    let error = RsAuth::builder()
        .ports(ports)
        .config(config)
        .build()
        .await
        .expect_err("no storage");
    assert!(matches!(error, crate::BuildError::VaultUnavailable { .. }));
}
