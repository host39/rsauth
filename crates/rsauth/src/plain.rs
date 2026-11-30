//! The functions-first flow without any HTTP framework, over core's in-memory fakes: what an
//! application on another framework does by hand. These tests build without the `axum` feature.

use std::net::IpAddr;

use rsauth_core::testing::Fakes;

use crate::{
    AuthConfig, AuthError, ClientInfo, IpRange, Registration, Role, RsAuth, bearer, client_ip,
};

const SETUP: &str = "a-long-enough-setup-token";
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
