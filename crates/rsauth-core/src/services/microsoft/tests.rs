//! `MicrosoftService` rules: accounts linked by tenant and object id, created pending (or active)
//! on the first sign-in, disabled accounts refused, unique usernames, and first-run setup with
//! the setup token.

use crate::config::Signups;
use chrono::DateTime;

use crate::config::{AuthConfig, MicrosoftConfig, NewAccounts};
use crate::entities::{NewUser, Principal, UserPatch};
use crate::error::AuthError;
use crate::ports::{Clock, IdentityRepository, UserRepository};
use crate::services::AuthService;
use crate::services::fixture::SETUP;
use crate::testing::{FAKE_TENANT, FakeVerifier, Fakes};
use crate::values::{AuthMethod, DisplayName, Role, SessionId, UserId, Username};

const CLIENT: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

async fn start(fakes: &Fakes, methods: &[AuthMethod], new_accounts: NewAccounts) -> AuthService {
    let microsoft = MicrosoftConfig::builder(FAKE_TENANT, CLIENT)
        .new_accounts(new_accounts)
        .build()
        .expect("valid");
    let config = AuthConfig::builder()
        .methods(methods.to_vec())
        .microsoft(microsoft)
        .registration(Signups::Open)
        .setup_token(SETUP)
        .opaque_setup(crate::testing::Fakes::SETUP)
        .build()
        .expect("valid");
    AuthService::new(fakes.ports(), config)
        .await
        .expect("starts")
}

fn accept(fakes: &Fakes, token: &str, subject: &str, email: &str) {
    fakes
        .verifier
        .accept(token, FakeVerifier::identity(subject, Some(email), None));
}

#[tokio::test]
async fn the_first_sign_in_creates_a_pending_account_once() {
    let fakes = Fakes::new();
    accept(&fakes, "jwt.jane", "oid-jane", "Jane.Doe@example.com");
    let auth = start(&fakes, &[AuthMethod::Microsoft], NewAccounts::Pending).await;
    let first = auth.identify("jwt.jane").await.expect("verified");
    assert!(first.pending);
    assert_eq!(first.role, Role::User);
    assert_eq!(first.username, Username::new("jane_doe").expect("valid"));
    let user = auth.me(&first).await.expect("stored");
    assert_eq!(user.display_name.as_str(), "Jane.Doe@example.com");
    assert!(user.is_pending());
    let again = auth.identify("jwt.jane").await.expect("verified");
    assert_eq!(again.user_id, first.user_id);
    assert_eq!(fakes.store.count().await.expect("counted"), 1);
}

#[tokio::test]
async fn active_mode_creates_accounts_that_work_at_once() {
    let fakes = Fakes::new();
    accept(&fakes, "jwt.jane", "oid-jane", "jane@example.com");
    let auth = start(&fakes, &[AuthMethod::Microsoft], NewAccounts::Active).await;
    let principal = auth.identify("jwt.jane").await.expect("verified");
    assert!(!principal.pending);
    assert_eq!(principal.role, Role::User);
}

#[tokio::test]
async fn accounts_follow_the_object_id_not_the_email() {
    let fakes = Fakes::new();
    accept(&fakes, "jwt.jane", "oid-jane", "jane@example.com");
    // A new person who later receives the same address gets a new account.
    accept(&fakes, "jwt.other", "oid-other", "jane@example.com");
    // The same person after an address change keeps theirs.
    accept(&fakes, "jwt.renamed", "oid-jane", "jane.smith@example.com");
    let auth = start(&fakes, &[AuthMethod::Microsoft], NewAccounts::Active).await;
    let jane = auth.identify("jwt.jane").await.expect("verified");
    let other = auth.identify("jwt.other").await.expect("verified");
    assert_ne!(jane.user_id, other.user_id);
    assert_eq!(other.username, Username::new("jane_2").expect("valid"));
    let renamed = auth.identify("jwt.renamed").await.expect("verified");
    assert_eq!(renamed.user_id, jane.user_id);
    assert_eq!(renamed.username, jane.username);
}

#[tokio::test]
async fn taken_usernames_get_numbered_then_random_suffixes() {
    let fakes = Fakes::new();
    let auth = start(&fakes, &[AuthMethod::Microsoft], NewAccounts::Active).await;
    let mut names = Vec::new();
    for index in 0..8 {
        let token = format!("jwt.sam{index}");
        accept(
            &fakes,
            &token,
            &format!("oid-sam-{index}"),
            "sam@example.com",
        );
        names.push(auth.verify(&token).await.expect("verified").username);
    }
    let names: Vec<&str> = names.iter().map(Username::as_str).collect();
    assert_eq!(&names[..5], ["sam", "sam_2", "sam_3", "sam_4", "sam_5"]);
    // Once the numbered names are gone, eight random hex digits follow.
    for random in &names[5..] {
        assert!(random.starts_with("sam_") && random.len() == 12, "{random}");
    }
}

#[tokio::test]
async fn invalid_tokens_and_disabled_accounts_are_refused() {
    let fakes = Fakes::new();
    accept(&fakes, "jwt.jane", "oid-jane", "jane@example.com");
    let auth = start(&fakes, &[AuthMethod::Microsoft], NewAccounts::Active).await;
    let error = auth.identify("jwt.unknown").await.expect_err("invalid");
    assert!(matches!(error, AuthError::Unauthorized));
    assert_eq!(
        fakes.store.count().await.expect("counted"),
        0,
        "nothing created"
    );
    let jane = auth.identify("jwt.jane").await.expect("verified");
    let disable = UserPatch {
        disabled: Some(true),
        ..UserPatch::default()
    };
    fakes
        .store
        .update(jane.user_id, &disable, fakes.clock.now())
        .await
        .expect("disabled");
    let error = auth.identify("jwt.jane").await.expect_err("disabled");
    assert_eq!(error.code(), "FORBIDDEN");
    assert_eq!(error.to_string(), "This account is disabled.");
}

#[tokio::test]
async fn setup_makes_the_first_administrator_with_the_token() {
    let fakes = Fakes::new();
    accept(&fakes, "jwt.jane", "oid-jane", "jane@example.com");
    accept(&fakes, "jwt.sam", "oid-sam", "sam@example.com");
    let auth = start(&fakes, &[AuthMethod::Microsoft], NewAccounts::Pending).await;
    let microsoft = auth.microsoft().expect("microsoft");
    let jane = auth.identify("jwt.jane").await.expect("verified");
    let error = microsoft.setup(&jane, None).await.expect_err("no token");
    assert!(matches!(error, AuthError::SetupRequired));
    let error = microsoft
        .setup(&jane, Some("not-the-setup-token"))
        .await
        .expect_err("wrong token");
    assert!(matches!(error, AuthError::SetupRequired));
    let admin = microsoft.setup(&jane, Some(SETUP)).await.expect("claimed");
    assert_eq!(admin.role, Role::Administrator);
    assert!(!admin.is_pending());
    let jane = auth.identify("jwt.jane").await.expect("verified");
    assert_eq!(jane.role, Role::Administrator);
    assert!(!jane.pending);
    // Setup is over: nobody else can claim it, token or not.
    let sam = auth.identify("jwt.sam").await.expect("verified");
    let error = microsoft.setup(&sam, Some(SETUP)).await.expect_err("done");
    assert_eq!(error.code(), "FORBIDDEN");
    assert_eq!(error.to_string(), "Setup is already complete.");
}

#[tokio::test]
async fn setup_needs_a_microsoft_caller() {
    let fakes = Fakes::new();
    let auth = start(
        &fakes,
        &[AuthMethod::Password, AuthMethod::Microsoft],
        NewAccounts::Pending,
    )
    .await;
    let caller = Principal::new(
        UserId::generate(),
        Username::new("someone").expect("valid"),
        Role::User,
        SessionId::generate(),
    );
    let error = auth
        .microsoft()
        .expect("microsoft")
        .setup(&caller, Some(SETUP))
        .await
        .expect_err("password caller");
    assert_eq!(error.code(), "FORBIDDEN");
}

#[tokio::test]
async fn password_setup_stays_open_while_only_pending_accounts_exist() {
    let fakes = Fakes::new();
    accept(&fakes, "jwt.jane", "oid-jane", "jane@example.com");
    let auth = start(
        &fakes,
        &[AuthMethod::Password, AuthMethod::Microsoft],
        NewAccounts::Pending,
    )
    .await;
    auth.identify("jwt.jane").await.expect("pending account");
    let signed = crate::services::fixture::register(
        auth.opaque().expect("password"),
        "root",
        crate::services::fixture::PASSWORD,
    )
    .await
    .expect("first administrator");
    assert_eq!(signed.user.role, Role::Administrator);
    // Now setup is over for Microsoft sign-in too.
    let jane = auth.identify("jwt.jane").await.expect("verified");
    let error = auth
        .microsoft()
        .expect("microsoft")
        .setup(&jane, Some(SETUP))
        .await
        .expect_err("done");
    assert_eq!(error.code(), "FORBIDDEN");
}

#[tokio::test]
async fn a_concurrent_first_sign_in_links_one_account() {
    let fakes = Fakes::new();
    let identity = FakeVerifier::identity("oid-jane", Some("jane@example.com"), None);
    let first = fakes
        .store
        .link(&identity.key, new_user("jane"), true)
        .await
        .expect("linked");
    let second = fakes
        .store
        .link(&identity.key, new_user("jane_2"), true)
        .await
        .expect("linked");
    assert!(first.1);
    assert!(!second.1);
    assert_eq!(first.0.id, second.0.id);
    assert_eq!(fakes.store.count().await.expect("counted"), 1);
}

fn new_user(username: &str) -> NewUser {
    NewUser {
        id: UserId::generate(),
        username: Username::new(username).expect("valid"),
        display_name: DisplayName::new(username).expect("valid"),
        role: Role::User,
        created_at: DateTime::UNIX_EPOCH,
    }
}
