//! `OidcService` rules: the ID token is exchanged for a session only with the nonce the client
//! started with; accounts are linked by issuer and subject, created pending (or active) on the
//! first sign-in with a username from `preferred_username`; disabled accounts are refused; and
//! first-run setup works with the setup token.

use crate::config::Signups;
use crate::config::{AuthConfig, NewAccounts, OidcConfig};
use crate::entities::{Principal, Provider, UserPatch};
use crate::error::AuthError;
use crate::ports::UserRepository;
use crate::services::AuthService;
use crate::services::fixture::{SETUP, client};
use crate::testing::{FAKE_ISSUER, FakeVerifier, Fakes};
use crate::values::{AuthMethod, Role, SessionId, Username};

const NONCE: &str = "n-0S6_WzA2Mj";

async fn start(fakes: &Fakes, methods: &[AuthMethod], new_accounts: NewAccounts) -> AuthService {
    let oidc = OidcConfig::builder(FAKE_ISSUER, "my-app")
        .name("Example SSO")
        .new_accounts(new_accounts)
        .build()
        .expect("valid");
    let config = AuthConfig::builder()
        .methods(methods.to_vec())
        .oidc(oidc)
        .registration(Signups::Open)
        .setup_token(SETUP)
        .opaque_setup(crate::testing::Fakes::SETUP)
        .build()
        .expect("valid");
    AuthService::new(fakes.ports(), config)
        .await
        .expect("starts")
}

fn accept(fakes: &Fakes, token: &str, subject: &str, username: &str) {
    fakes.oidc.accept(
        token,
        FakeVerifier::openid(subject, Some(username), Some("Jane Doe"), NONCE),
    );
}

#[tokio::test]
async fn exchanges_an_id_token_for_a_session() {
    let fakes = Fakes::new();
    accept(&fakes, "id.jane", "sub-jane", "Jane.Doe");
    let auth = start(&fakes, &[AuthMethod::Oidc], NewAccounts::Pending).await;
    let oidc = auth.oidc().expect("enabled");
    let signed = oidc
        .sign_in("id.jane", NONCE, &client())
        .await
        .expect("signed in");
    assert_eq!(
        signed.user.username,
        Username::new("jane_doe").expect("valid")
    );
    assert_eq!(signed.user.display_name.as_str(), "Jane Doe");
    assert!(signed.user.is_pending());
    assert_eq!(signed.session.methods, [AuthMethod::Oidc]);
    // The session token works like any session; the principal says how it was made.
    let principal = auth.identify(signed.token.expose()).await.expect("session");
    assert_eq!(principal.method, AuthMethod::Oidc);
    assert_eq!(principal.session_id, Some(signed.session.id));
    assert!(principal.pending);
    let error = auth
        .verify(signed.token.expose())
        .await
        .expect_err("pending");
    assert!(matches!(error, AuthError::AccountPending));
    // The same token is exchanged once.
    let error = oidc
        .sign_in("id.jane", NONCE, &client())
        .await
        .expect_err("replayed");
    assert!(matches!(error, AuthError::Unauthorized), "{error:?}");
    // The same person signs in again, with a new token, into the same account.
    accept(&fakes, "id.jane-2", "sub-jane", "Jane.Doe");
    let again = oidc
        .sign_in("id.jane-2", NONCE, &client())
        .await
        .expect("again");
    assert_eq!(again.user.id, signed.user.id);
    assert_eq!(fakes.store.count().await.expect("counted"), 1);
    // The session list and sign-out work while password sign-in is off.
    let sessions = auth.session_service().expect("sessions");
    assert_eq!(sessions.list(&principal).await.expect("listed").len(), 2);
    sessions.logout(&principal).await.expect("signed out");
    assert!(auth.identify(signed.token.expose()).await.is_err());
}

#[tokio::test]
async fn refuses_a_nonce_that_does_not_match() {
    let fakes = Fakes::new();
    accept(&fakes, "id.jane", "sub-jane", "jane");
    fakes.oidc.accept(
        "id.bare",
        FakeVerifier::openid("sub-bare", Some("bare"), None, NONCE).nonce(None),
    );
    let auth = start(&fakes, &[AuthMethod::Oidc], NewAccounts::Active).await;
    let oidc = auth.oidc().expect("enabled");
    for (token, nonce) in [
        ("id.jane", "another-nonce"),
        ("id.jane", "n-0S6_WzA2Mj "),
        ("id.bare", NONCE),
    ] {
        let error = oidc
            .sign_in(token, nonce, &client())
            .await
            .expect_err("refused");
        assert!(matches!(error, AuthError::Unauthorized), "{error:?}");
    }
    let error = oidc
        .sign_in("id.unknown", NONCE, &client())
        .await
        .expect_err("refused");
    assert!(matches!(error, AuthError::Unauthorized));
    for (token, nonce, field) in [
        ("", NONCE, "idToken"),
        ("id.jane", "", "nonce"),
        ("id.jane", &"n".repeat(513), "nonce"),
    ] {
        let error = oidc
            .sign_in(token, nonce, &client())
            .await
            .expect_err("invalid");
        assert!(
            matches!(&error, AuthError::Validation { field: name, .. } if name == field),
            "{error:?}"
        );
    }
    assert_eq!(
        fakes.store.count().await.expect("counted"),
        0,
        "no account created"
    );
    assert!(fakes.store.all_sessions().is_empty(), "no session issued");
}

#[tokio::test]
async fn accounts_follow_the_subject_and_usernames_get_suffixes() {
    let fakes = Fakes::new();
    accept(&fakes, "id.jane", "sub-jane", "jane");
    // Someone else with the same preferred username gets a suffix, never the account.
    accept(&fakes, "id.other", "sub-other", "jane");
    // The same person after a username change keeps theirs.
    accept(&fakes, "id.renamed", "sub-jane", "jane.smith");
    let auth = start(&fakes, &[AuthMethod::Oidc], NewAccounts::Active).await;
    let oidc = auth.oidc().expect("enabled");
    let jane = oidc
        .sign_in("id.jane", NONCE, &client())
        .await
        .expect("jane");
    let other = oidc
        .sign_in("id.other", NONCE, &client())
        .await
        .expect("other");
    assert_ne!(jane.user.id, other.user.id);
    assert_eq!(other.user.username, Username::new("jane_2").expect("valid"));
    let renamed = oidc
        .sign_in("id.renamed", NONCE, &client())
        .await
        .expect("renamed");
    assert_eq!(renamed.user.id, jane.user.id);
    assert!(!renamed.user.is_pending());
}

#[tokio::test]
async fn disabled_accounts_get_no_session() {
    let fakes = Fakes::new();
    accept(&fakes, "id.jane", "sub-jane", "jane");
    let auth = start(&fakes, &[AuthMethod::Oidc], NewAccounts::Active).await;
    let oidc = auth.oidc().expect("enabled");
    let signed = oidc
        .sign_in("id.jane", NONCE, &client())
        .await
        .expect("signed in");
    let patch = UserPatch {
        disabled: Some(true),
        ..UserPatch::default()
    };
    fakes
        .store
        .update(signed.user.id, &patch, chrono::DateTime::UNIX_EPOCH)
        .await
        .expect("disabled");
    let sessions = fakes.store.all_sessions().len();
    accept(&fakes, "id.jane-2", "sub-jane", "jane");
    let error = oidc
        .sign_in("id.jane-2", NONCE, &client())
        .await
        .expect_err("disabled");
    assert_eq!(error.code(), "FORBIDDEN");
    assert_eq!(fakes.store.all_sessions().len(), sessions);
    assert!(auth.identify(signed.token.expose()).await.is_err());
    // A refused exchange does not use the token up: it works once the account is enabled.
    let patch = UserPatch {
        disabled: Some(false),
        ..UserPatch::default()
    };
    fakes
        .store
        .update(signed.user.id, &patch, chrono::DateTime::UNIX_EPOCH)
        .await
        .expect("enabled");
    oidc.sign_in("id.jane-2", NONCE, &client())
        .await
        .expect("signed in after the refusal");
}

#[tokio::test]
async fn exchanged_tokens_are_forgotten_once_they_could_no_longer_verify() {
    let fakes = Fakes::new();
    accept(&fakes, "id.jane", "sub-jane", "jane");
    let auth = start(&fakes, &[AuthMethod::Oidc], NewAccounts::Active).await;
    let oidc = auth.oidc().expect("enabled");
    oidc.sign_in("id.jane", NONCE, &client())
        .await
        .expect("signed in");
    // Ten minutes of age plus twice the 60 second skew: still remembered just before.
    fakes
        .clock
        .advance(chrono::TimeDelta::seconds(10 * 60 + 2 * 60 - 1));
    assert!(oidc.sign_in("id.jane", NONCE, &client()).await.is_err());
    fakes.clock.advance(chrono::TimeDelta::seconds(1));
    // The fake verifier ignores time; a real one refuses the token by now.
    oidc.sign_in("id.jane", NONCE, &client())
        .await
        .expect("forgotten");
}

#[tokio::test]
async fn each_token_is_exchanged_once_across_instances() {
    let fakes = Fakes::new();
    accept(&fakes, "id.jane", "sub-jane", "jane");
    // Two instances on one store: the record of exchanged tokens is shared, as in Postgres.
    let first = start(&fakes, &[AuthMethod::Oidc], NewAccounts::Active).await;
    let second = start(&fakes, &[AuthMethod::Oidc], NewAccounts::Active).await;
    first
        .oidc()
        .expect("enabled")
        .sign_in("id.jane", NONCE, &client())
        .await
        .expect("signed in");
    let error = second
        .oidc()
        .expect("enabled")
        .sign_in("id.jane", NONCE, &client())
        .await
        .expect_err("replayed on another instance");
    assert!(matches!(error, AuthError::Unauthorized), "{error:?}");
    // The purge drops the record once the verifier could no longer accept the token.
    assert_eq!(first.purge().await.expect("purged"), 0);
    fakes.clock.advance(chrono::TimeDelta::minutes(13));
    assert_eq!(first.purge().await.expect("purged"), 1);
}

#[tokio::test]
async fn a_failing_record_refuses_the_exchange() {
    let fakes = Fakes::new();
    accept(&fakes, "id.jane", "sub-jane", "jane");
    let auth = start(&fakes, &[AuthMethod::Oidc], NewAccounts::Active).await;
    fakes.store.set_failing(true);
    let error = auth
        .oidc()
        .expect("enabled")
        .sign_in("id.jane", NONCE, &client())
        .await
        .expect_err("no record, no session");
    assert!(matches!(error, AuthError::Internal { .. }), "{error:?}");
    fakes.store.set_failing(false);
    assert!(fakes.store.all_sessions().is_empty());
    auth.oidc()
        .expect("enabled")
        .sign_in("id.jane", NONCE, &client())
        .await
        .expect("the token was not used up");
}

#[tokio::test]
async fn identities_of_another_provider_or_issuer_are_refused() {
    let fakes = Fakes::new();
    let mut other = FakeVerifier::openid("sub-jane", Some("jane"), None, NONCE);
    other.key.tenant = "https://other.example.com".to_owned();
    fakes.oidc.accept("id.issuer", other);
    let mut microsoft = FakeVerifier::openid("sub-jane", Some("jane"), None, NONCE);
    microsoft.key.provider = Provider::Microsoft;
    fakes.oidc.accept("id.microsoft", microsoft);
    let auth = start(&fakes, &[AuthMethod::Oidc], NewAccounts::Active).await;
    let oidc = auth.oidc().expect("enabled");
    for token in ["id.issuer", "id.microsoft"] {
        let error = oidc
            .sign_in(token, NONCE, &client())
            .await
            .expect_err("refused");
        assert!(
            matches!(error, AuthError::Unauthorized),
            "{token}: {error:?}"
        );
    }
    assert_eq!(fakes.store.count().await.expect("counted"), 0);
}

#[tokio::test]
async fn the_first_administrator_claims_setup_with_the_token() {
    let fakes = Fakes::new();
    accept(&fakes, "id.jane", "sub-jane", "jane");
    accept(&fakes, "id.bob", "sub-bob", "bob");
    let auth = start(&fakes, &[AuthMethod::Oidc], NewAccounts::Pending).await;
    let oidc = auth.oidc().expect("enabled");
    let jane = oidc
        .sign_in("id.jane", NONCE, &client())
        .await
        .expect("signed in");
    let principal = auth.identify(jane.token.expose()).await.expect("session");
    let error = oidc
        .setup(&principal, Some("wrong-setup-token"))
        .await
        .expect_err("wrong");
    assert!(matches!(error, AuthError::SetupRequired));
    // A caller of another method cannot claim setup on this route.
    let other = Principal::new(
        principal.user_id,
        principal.username.clone(),
        Role::User,
        SessionId::generate(),
    );
    let error = oidc.setup(&other, Some(SETUP)).await.expect_err("not oidc");
    assert_eq!(error.code(), "FORBIDDEN");
    let root = oidc.setup(&principal, Some(SETUP)).await.expect("claimed");
    assert_eq!(root.role, Role::Administrator);
    assert!(!root.is_pending());
    assert!(!auth.setup_status().await.expect("status").needs_setup);
    // Setup happens once.
    let bob = oidc
        .sign_in("id.bob", NONCE, &client())
        .await
        .expect("signed in");
    let bob = auth.identify(bob.token.expose()).await.expect("session");
    let error = oidc.setup(&bob, Some(SETUP)).await.expect_err("complete");
    assert_eq!(error.code(), "FORBIDDEN");
}

#[tokio::test]
async fn setup_status_names_the_provider() {
    let fakes = Fakes::new();
    let auth = start(&fakes, &[AuthMethod::Oidc], NewAccounts::Pending).await;
    let status = auth.setup_status().await.expect("status");
    assert_eq!(status.methods, [AuthMethod::Oidc]);
    let provider = status.oidc.expect("oidc");
    assert_eq!(provider.name, "Example SSO");
    assert_eq!(provider.issuer, FAKE_ISSUER);
    assert_eq!(provider.client_id, "my-app");
    assert_eq!(status.registration, Signups::Off);
}

/// A token whose signature is re-encoded (an ECDSA signature `(r, s)` is also valid as
/// `(r, n - s)`) is the same token: it is not exchanged a second time.
#[tokio::test]
async fn another_encoding_of_the_signature_is_a_replay() {
    let fakes = Fakes::new();
    accept(&fakes, "header.claims.signature", "sub-jane", "jane");
    accept(&fakes, "header.claims.other-signature", "sub-jane", "jane");
    let auth = start(&fakes, &[AuthMethod::Oidc], NewAccounts::Active).await;
    let oidc = auth.oidc().expect("enabled");
    oidc.sign_in("header.claims.signature", NONCE, &client())
        .await
        .expect("signed in");
    let error = oidc
        .sign_in("header.claims.other-signature", NONCE, &client())
        .await
        .expect_err("replayed");
    assert!(matches!(error, AuthError::Unauthorized), "{error:?}");
}
