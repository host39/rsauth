//! `EmailService` rules: one challenge is redeemed once, by code or by link; expired,
//! superseded, and guessed challenges fail alike; the answer to a start is the same for every
//! address; accounts are found by verified email only and created as the configuration says;
//! first-run setup needs the setup token; and the limits hold per address and per client IP.

use chrono::TimeDelta;

use crate::config::{AuthConfig, EmailAccounts, EmailConfig};
use crate::entities::{NewPassword, NewUser, Principal, Purpose, UserPatch, read_code};
use crate::error::AuthError;
use crate::ports::{EmailRepository, Mail, UserRepository};
use crate::services::fixture::{PASSWORD, SETUP, client, client_at, registration};
use crate::services::{AuthService, EmailService};
use crate::testing::{FakeMailer, Fakes};
use crate::values::{
    AuthMethod, ClientInfo, DisplayName, Email, Role, SessionId, UserId, Username,
};

const JANE: &str = "jane@example.com";
const TEST_SECRET: &str = "Zq4Hk1Vb9zR7mT2xW8pL3nC6yF0dJ5sGa";

async fn start_with(fakes: &Fakes, methods: &[AuthMethod], email: EmailConfig) -> AuthService {
    let config = AuthConfig::builder()
        .methods(methods.to_vec())
        .email(email)
        .setup_token(SETUP)
        .build()
        .expect("valid");
    AuthService::new(fakes.ports(), config)
        .await
        .expect("starts")
}

async fn start(fakes: &Fakes, new_accounts: EmailAccounts) -> AuthService {
    let email = EmailConfig::builder("https://app.example/auth/email", TEST_SECRET)
        .new_accounts(new_accounts)
        .build()
        .expect("valid");
    start_with(fakes, &[AuthMethod::Email], email).await
}

/// Starts a sign-in and runs its delivery to the end.
async fn send(email: &std::sync::Arc<EmailService>, address: &str) {
    send_from(email, address, &client()).await;
}

async fn send_from(email: &std::sync::Arc<EmailService>, address: &str, from: &ClientInfo) {
    email
        .start(address, from)
        .expect("started")
        .send()
        .await
        .expect("delivered");
}

fn last(fakes: &Fakes, address: &str) -> Mail {
    fakes.mailer.last(address).expect("a mail was sent")
}

fn code(mail: &Mail) -> String {
    mail.code().to_owned()
}

fn token(mail: &Mail) -> String {
    FakeMailer::token(mail).expect("a link with a token")
}

/// A code that differs from `code` in its first symbol.
fn wrong(code: &str) -> String {
    let code = read_code(code).expect("a code");
    let first = if code.starts_with('A') { 'B' } else { 'A' };
    format!("{first}{}", &code[1..])
}

#[tokio::test]
async fn a_code_signs_in_once_and_creates_an_account_when_open() {
    let fakes = Fakes::new();
    let auth = start(&fakes, EmailAccounts::Open).await;
    let email = auth.email().expect("enabled").clone();
    send(&email, "Jane.Doe@Example.com").await;
    let mail = last(&fakes, "jane.doe@example.com");
    assert_eq!(mail.purpose(), Purpose::SignIn);
    let signed = email
        .verify_code(
            "jane.doe@example.com",
            &code(&mail).to_lowercase(),
            &client(),
        )
        .await
        .expect("signed in");
    assert_eq!(signed.user.username.as_str(), "jane_doe");
    assert_eq!(signed.user.display_name.as_str(), "jane.doe");
    assert_eq!(signed.user.role, Role::User);
    assert!(!signed.user.is_pending());
    assert_eq!(
        signed.user.verified_email().map(Email::as_str),
        Some("jane.doe@example.com")
    );
    assert_eq!(signed.session.methods, [AuthMethod::Email]);
    let principal = auth.verify(signed.token.expose()).await.expect("session");
    assert_eq!(principal.method, AuthMethod::Email);
    // Used once: neither the code nor the link works again.
    let error = email
        .verify_code("jane.doe@example.com", &code(&mail), &client())
        .await
        .expect_err("used");
    assert!(matches!(error, AuthError::InvalidCode), "{error:?}");
    let error = email
        .verify_token(&token(&mail), &client())
        .await
        .expect_err("used");
    assert!(matches!(error, AuthError::InvalidCode), "{error:?}");
    // A second sign-in finds the same account.
    send(&email, "jane.doe@example.com").await;
    let again = email
        .verify_token(&token(&last(&fakes, "jane.doe@example.com")), &client())
        .await
        .expect("signed in");
    assert_eq!(again.user.id, signed.user.id);
}

#[tokio::test]
async fn the_link_signs_in_and_burns_the_code() {
    let fakes = Fakes::new();
    let auth = start(&fakes, EmailAccounts::Pending).await;
    let email = auth.email().expect("enabled").clone();
    send(&email, JANE).await;
    let mail = last(&fakes, JANE);
    assert!(
        mail.link()
            .is_some_and(|link| link.starts_with("https://app.example/auth/email#token="))
    );
    let signed = email
        .verify_token(&token(&mail), &client())
        .await
        .expect("signed in");
    assert!(signed.user.is_pending());
    let error = auth
        .verify(signed.token.expose())
        .await
        .expect_err("pending");
    assert!(matches!(error, AuthError::AccountPending));
    let error = email
        .verify_code(JANE, &code(&mail), &client())
        .await
        .expect_err("used by the link");
    assert!(matches!(error, AuthError::InvalidCode));
}

#[tokio::test]
async fn expired_challenges_fail() {
    let fakes = Fakes::new();
    let auth = start(&fakes, EmailAccounts::Open).await;
    let email = auth.email().expect("enabled").clone();
    send(&email, JANE).await;
    let mail = last(&fakes, JANE);
    fakes.clock.advance(TimeDelta::minutes(15));
    for result in [
        email.verify_code(JANE, &code(&mail), &client()).await,
        email.verify_token(&token(&mail), &client()).await,
    ] {
        assert!(matches!(result, Err(AuthError::InvalidCode)), "{result:?}");
    }
    assert_eq!(fakes.store.all_users().len(), 0);
}

#[tokio::test]
async fn wrong_codes_end_the_code_but_not_the_link() {
    let fakes = Fakes::new();
    let auth = start(&fakes, EmailAccounts::Open).await;
    let email = auth.email().expect("enabled").clone();
    send(&email, JANE).await;
    let mail = last(&fakes, JANE);
    for _ in 0..5 {
        let error = email
            .verify_code(JANE, &wrong(&code(&mail)), &client())
            .await
            .expect_err("wrong");
        assert!(matches!(error, AuthError::InvalidCode));
    }
    let result = email.verify_code(JANE, &code(&mail), &client()).await;
    assert!(matches!(result, Err(AuthError::InvalidCode)), "{result:?}");
    let challenge = fakes.store.all_challenges().pop().expect("stored");
    assert_eq!(challenge.attempts, 5);
    // A stranger's guesses cannot cancel the mail: its link, too long to guess, still works.
    email
        .verify_token(&token(&mail), &client())
        .await
        .expect("the link still signs in");
    // Malformed codes and tokens fail the same way.
    for result in [
        email.verify_code(JANE, "nope", &client()).await,
        email.verify_token("not a token!", &client()).await,
        email.verify_token("", &client()).await,
    ] {
        assert!(matches!(result, Err(AuthError::InvalidCode)), "{result:?}");
    }
}

#[tokio::test]
async fn a_new_challenge_supersedes_the_old_one() {
    let fakes = Fakes::new();
    let auth = start(&fakes, EmailAccounts::Open).await;
    let email = auth.email().expect("enabled").clone();
    send(&email, JANE).await;
    let first = last(&fakes, JANE);
    send(&email, JANE).await;
    let second = last(&fakes, JANE);
    for result in [
        email.verify_code(JANE, &code(&first), &client()).await,
        email.verify_token(&token(&first), &client()).await,
    ] {
        assert!(matches!(result, Err(AuthError::InvalidCode)), "{result:?}");
    }
    email
        .verify_code(JANE, &code(&second), &client())
        .await
        .expect("the newest works");
}

#[tokio::test]
async fn a_code_of_one_address_does_not_redeem_another() {
    let fakes = Fakes::new();
    let auth = start(&fakes, EmailAccounts::Open).await;
    let email = auth.email().expect("enabled").clone();
    send(&email, JANE).await;
    send(&email, "john@example.com").await;
    let jane = last(&fakes, JANE);
    let error = email
        .verify_code("john@example.com", &code(&jane), &client())
        .await
        .expect_err("another address");
    assert!(matches!(error, AuthError::InvalidCode));
}

#[tokio::test]
async fn starts_answer_alike_and_mail_only_known_addresses_while_off() {
    let fakes = Fakes::new();
    let auth = start_with(
        &fakes,
        &[AuthMethod::Password, AuthMethod::Email],
        EmailConfig::builder("https://app.example/auth/email", TEST_SECRET)
            .build()
            .expect("valid"),
    )
    .await;
    let password = auth.password().expect("enabled").clone();
    let email = auth.email().expect("enabled").clone();
    let root = password
        .register(registration("root"), Some(SETUP), &client())
        .await
        .expect("registered");
    fakes
        .store
        .verify(
            root.user.id,
            &Email::new(JANE).expect("valid"),
            crate::ports::Clock::now(fakes.clock.as_ref()),
        )
        .await
        .expect("verified");
    // Both starts succeed with the same lifetime; only the account's address gets mail.
    let known = email.start(JANE, &client()).expect("started");
    let unknown = email
        .start("nobody@example.com", &client())
        .expect("started");
    assert_eq!(known.lifetime(), unknown.lifetime());
    known.send().await.expect("delivered");
    unknown.send().await.expect("delivered");
    assert_eq!(fakes.mailer.sent().len(), 1);
    // A challenge is stored for both, so redeeming behaves alike.
    assert_eq!(fakes.store.all_challenges().len(), 2);
    let error = email
        .verify_code("nobody@example.com", "AAAA-AAAA", &client())
        .await
        .expect_err("no mail");
    assert!(matches!(error, AuthError::InvalidCode));
    // The password account signs in by email with its verified address.
    let signed = email
        .verify_code(JANE, &code(&last(&fakes, JANE)), &client())
        .await
        .expect("signed in");
    assert_eq!(signed.user.id, root.user.id);
    assert_eq!(signed.user.role, Role::Administrator);
    // Invalid addresses fail validation, the same for everyone.
    let error = email
        .start("not an address", &client())
        .err()
        .expect("invalid");
    assert!(matches!(error, AuthError::Validation { ref field, .. } if field == "email"));
}

#[tokio::test]
async fn unverified_emails_never_select_an_account() {
    let fakes = Fakes::new();
    let auth = start(&fakes, EmailAccounts::Open).await;
    let email = auth.email().expect("enabled").clone();
    send(&email, JANE).await;
    let created = email
        .verify_code(JANE, &code(&last(&fakes, JANE)), &client())
        .await
        .expect("created");
    // Mark the address unverified: the next redemption creates a new account instead.
    let mut users = fakes.store.all_users();
    let user = users.pop().expect("one account");
    assert_eq!(user.id, created.user.id);
    fakes.store.unverify(user.id);
    send(&email, JANE).await;
    let other = email
        .verify_code(JANE, &code(&last(&fakes, JANE)), &client())
        .await
        .expect("signed in");
    assert_ne!(other.user.id, created.user.id);
    assert_eq!(other.user.username.as_str(), "jane_2");
}

#[tokio::test]
async fn disabled_accounts_get_no_mail_and_cannot_sign_in() {
    let fakes = Fakes::new();
    let auth = start(&fakes, EmailAccounts::Open).await;
    let email = auth.email().expect("enabled").clone();
    send(&email, JANE).await;
    let mail = last(&fakes, JANE);
    let signed = email
        .verify_code(JANE, &code(&mail), &client())
        .await
        .expect("created");
    let patch = UserPatch {
        disabled: Some(true),
        ..Default::default()
    };
    fakes
        .store
        .update(
            signed.user.id,
            &patch,
            crate::ports::Clock::now(fakes.clock.as_ref()),
        )
        .await
        .expect("disabled");
    send(&email, JANE).await;
    assert_eq!(
        fakes.mailer.sent().len(),
        1,
        "no mail to a disabled account"
    );
    assert!(!auth.verify(signed.token.expose()).await.is_ok());
}

#[tokio::test]
async fn closed_sign_ups_refuse_a_valid_code_without_an_account() {
    let fakes = Fakes::new();
    let auth = start(&fakes, EmailAccounts::Open).await;
    let email = auth.email().expect("enabled").clone();
    send(&email, JANE).await;
    let mail = last(&fakes, JANE);
    // The same store, now with sign-ups off (as after a configuration change).
    let closed = start(&fakes, EmailAccounts::Off).await;
    let error = closed
        .email()
        .expect("enabled")
        .verify_code(JANE, &code(&mail), &client())
        .await
        .expect_err("closed");
    assert!(matches!(error, AuthError::RegistrationClosed), "{error:?}");
}

#[tokio::test]
async fn limits_challenges_per_address_silently() {
    let fakes = Fakes::new();
    let auth = start(&fakes, EmailAccounts::Open).await;
    let email = auth.email().expect("enabled").clone();
    for _ in 0..7 {
        send(&email, JANE).await;
    }
    assert_eq!(fakes.mailer.sent().len(), 5);
    fakes.clock.advance(TimeDelta::hours(1));
    send(&email, JANE).await;
    assert_eq!(fakes.mailer.sent().len(), 6);
}

#[tokio::test]
async fn limits_starts_and_failures_per_client_ip() {
    let fakes = Fakes::new();
    let settings = EmailConfig::builder("https://app.example/auth/email", TEST_SECRET)
        .ip_per_hour(2)
        .build()
        .expect("valid");
    let auth = start_with(&fakes, &[AuthMethod::Email], settings).await;
    let email = auth.email().expect("enabled").clone();
    let from = client_at("192.0.2.77");
    for _ in 0..2 {
        let _ = email.start(JANE, &from).expect("within the limit");
    }
    let error = email.start(JANE, &from).err().expect("over the limit");
    assert!(matches!(error, AuthError::RateLimited { .. }));
    let _ = email
        .start(JANE, &client_at("192.0.2.78"))
        .expect("another client");
    // Failed redemptions count toward the per-IP failure limit (30 by default).
    for _ in 0..30 {
        let error = email
            .verify_token("unknown-token", &from)
            .await
            .expect_err("unknown");
        assert!(matches!(error, AuthError::InvalidCode));
    }
    let error = email
        .verify_code(JANE, "AAAA-AAAA", &from)
        .await
        .expect_err("limited");
    assert!(matches!(error, AuthError::RateLimited { .. }), "{error:?}");
}

#[tokio::test]
async fn changes_and_confirms_an_address_by_code() {
    let fakes = Fakes::new();
    let auth = start_with(
        &fakes,
        &[AuthMethod::Password, AuthMethod::Email],
        EmailConfig::builder("https://app.example/auth/email", TEST_SECRET)
            .build()
            .expect("valid"),
    )
    .await;
    let password = auth.password().expect("enabled").clone();
    let email = auth.email().expect("enabled").clone();
    let root = password
        .register(registration("root"), Some(SETUP), &client())
        .await
        .expect("registered");
    let principal = auth.verify(root.token.expose()).await.expect("session");
    email
        .change(&principal, JANE, &client())
        .await
        .expect("started")
        .send()
        .await
        .expect("delivered");
    let mail = last(&fakes, JANE);
    assert_eq!(mail.purpose(), Purpose::Change);
    assert_eq!(mail.link(), None);
    // A change code does not sign anyone in.
    let error = email
        .verify_code(JANE, &code(&mail), &client())
        .await
        .expect_err("not a sign-in code");
    assert!(matches!(error, AuthError::InvalidCode));
    let user = email
        .confirm(&principal, &code(&mail), &client())
        .await
        .expect("confirmed");
    assert_eq!(user.verified_email().map(Email::as_str), Some(JANE));
    let error = email
        .confirm(&principal, &code(&mail), &client())
        .await
        .expect_err("used");
    assert!(matches!(error, AuthError::InvalidCode));
    // Another account cannot confirm the same address.
    let other = fakes
        .store
        .create(
            NewUser {
                id: UserId::generate(),
                username: Username::new("other").expect("valid"),
                display_name: DisplayName::new("Other").expect("valid"),
                role: Role::User,
                created_at: crate::ports::Clock::now(fakes.clock.as_ref()),
            },
            NewPassword {
                hash: PASSWORD.to_owned(),
                changed_at: crate::ports::Clock::now(fakes.clock.as_ref()),
            },
        )
        .await
        .expect("created");
    let other_principal = Principal::new(
        other.id,
        other.username.clone(),
        other.role,
        SessionId::generate(),
    )
    .signed_in(crate::ports::Clock::now(fakes.clock.as_ref()));
    email
        .change(&other_principal, JANE, &client())
        .await
        .expect("started")
        .send()
        .await
        .expect("delivered");
    let error = email
        .confirm(&other_principal, &code(&last(&fakes, JANE)), &client())
        .await
        .expect_err("taken");
    assert!(matches!(error, AuthError::EmailTaken), "{error:?}");
}

#[tokio::test]
async fn setup_needs_the_setup_token_and_an_email_sign_in() {
    let fakes = Fakes::new();
    let auth = start(&fakes, EmailAccounts::Pending).await;
    let email = auth.email().expect("enabled").clone();
    send(&email, JANE).await;
    let signed = email
        .verify_code(JANE, &code(&last(&fakes, JANE)), &client())
        .await
        .expect("signed in");
    // Email sign-in never makes an administrator by itself.
    assert_eq!(signed.user.role, Role::User);
    assert!(auth.setup_status().await.expect("status").needs_setup);
    let principal = auth
        .identify(signed.token.expose())
        .await
        .expect("pending session");
    let error = email
        .setup(&principal, Some("wrong-token-for-tests"))
        .await
        .expect_err("wrong token");
    assert!(matches!(error, AuthError::SetupRequired));
    let error = email.setup(&principal, None).await.expect_err("no token");
    assert!(matches!(error, AuthError::SetupRequired));
    let admin = email
        .setup(&principal, Some(SETUP))
        .await
        .expect("first administrator");
    assert_eq!(admin.role, Role::Administrator);
    assert!(!admin.is_pending());
    let error = email
        .setup(&principal, Some(SETUP))
        .await
        .expect_err("done");
    assert!(matches!(error, AuthError::Forbidden { .. }));
}

#[tokio::test]
async fn mail_failures_are_returned_and_logged_only() {
    let fakes = Fakes::new();
    let auth = start(&fakes, EmailAccounts::Open).await;
    let email = auth.email().expect("enabled").clone();
    fakes.mailer.set_failing(true);
    let delivery = email
        .start(JANE, &client())
        .expect("the answer is the same");
    let error = delivery.send().await.expect_err("mail failed");
    assert!(matches!(error, AuthError::Internal { .. }));
}

#[tokio::test]
async fn purge_drops_old_challenges() {
    let fakes = Fakes::new();
    let auth = start(&fakes, EmailAccounts::Open).await;
    let email = auth.email().expect("enabled").clone();
    send(&email, JANE).await;
    assert_eq!(auth.purge().await.expect("purged"), 0);
    fakes.clock.advance(TimeDelta::hours(2));
    assert_eq!(auth.purge().await.expect("purged"), 1);
    assert!(fakes.store.all_challenges().is_empty());
}

#[tokio::test]
async fn a_confirmed_change_notifies_the_previous_address() {
    let fakes = Fakes::new();
    let auth = start(&fakes, EmailAccounts::Open).await;
    let email = auth.email().expect("enabled").clone();
    send(&email, JANE).await;
    let signed = email
        .verify_code(JANE, &code(&last(&fakes, JANE)), &client())
        .await
        .expect("signed in");
    let principal = auth.verify(signed.token.expose()).await.expect("session");
    let new = "jane.new@example.org";
    email
        .change(&principal, new, &client())
        .await
        .expect("started")
        .send()
        .await
        .expect("delivered");
    let before = fakes.mailer.sent().len();
    let user = email
        .confirm(&principal, &code(&last(&fakes, new)), &client())
        .await
        .expect("confirmed");
    assert_eq!(user.verified_email().map(Email::as_str), Some(new));
    let sent = fakes.mailer.sent();
    assert_eq!(sent.len(), before + 1, "one notice");
    let notice = last(&fakes, JANE);
    assert_eq!(notice.purpose(), Purpose::Changed);
    assert_eq!(notice.code(), "");
    assert_eq!(notice.link(), None);
    assert!(notice.text().contains("j***@example.org"));
    assert!(!notice.text().contains(new));

    // The notice failing does not undo the change.
    let newer = "jane.newer@example.org";
    email
        .change(&principal, newer, &client())
        .await
        .expect("started")
        .send()
        .await
        .expect("delivered");
    let code = code(&last(&fakes, newer));
    fakes.mailer.set_failing(true);
    let user = email
        .confirm(&principal, &code, &client())
        .await
        .expect("confirmed though the notice failed");
    assert_eq!(user.verified_email().map(Email::as_str), Some(newer));
}

#[tokio::test]
async fn a_first_address_sends_no_notice() {
    let fakes = Fakes::new();
    let auth = start_with(
        &fakes,
        &[AuthMethod::Password, AuthMethod::Email],
        EmailConfig::builder("https://app.example/auth/email", TEST_SECRET)
            .build()
            .expect("valid"),
    )
    .await;
    let password = auth.password().expect("enabled").clone();
    let email = auth.email().expect("enabled").clone();
    let root = password
        .register(registration("root"), Some(SETUP), &client())
        .await
        .expect("registered");
    let principal = auth.verify(root.token.expose()).await.expect("session");
    email
        .change(&principal, JANE, &client())
        .await
        .expect("started")
        .send()
        .await
        .expect("delivered");
    email
        .confirm(&principal, &code(&last(&fakes, JANE)), &client())
        .await
        .expect("confirmed");
    assert!(
        fakes
            .mailer
            .sent()
            .iter()
            .all(|mail| mail.purpose() == Purpose::Change)
    );
}

#[tokio::test]
async fn deliveries_in_flight_are_bounded() {
    let fakes = Fakes::new();
    let auth = start_with(
        &fakes,
        &[AuthMethod::Email],
        EmailConfig::builder("https://app.example/auth/email", TEST_SECRET)
            .ip_per_hour(100_000)
            .build()
            .expect("valid"),
    )
    .await;
    let email = auth.email().expect("enabled").clone();
    let mut held = Vec::new();
    for number in 0..256 {
        held.push(
            email
                .start(&format!("user{number}@example.com"), &client())
                .expect("a slot"),
        );
    }
    let error = email
        .start("late@example.com", &client())
        .err()
        .expect("every slot is taken");
    assert!(matches!(error, AuthError::RateLimited { .. }), "{error:?}");
    // A delivery gives its slot back once sent (or dropped).
    held.pop().expect("held").send().await.expect("delivered");
    drop(held.pop());
    held.push(email.start("late@example.com", &client()).expect("a slot"));
    held.push(email.start("later@example.com", &client()).expect("a slot"));
    assert!(email.start("last@example.com", &client()).is_err());
}

/// A password account `name` and its caller, signed in through its session.
async fn signed_in(auth: &AuthService, name: &str) -> Principal {
    let password = auth.password().expect("enabled").clone();
    let setup = (name == "root").then_some(SETUP);
    let signed = password
        .register(registration(name), setup, &client())
        .await
        .expect("registered");
    auth.verify(signed.token.expose()).await.expect("session")
}

/// Password and email sign-in, with open registration.
async fn with_password(fakes: &Fakes, settings: EmailConfig) -> AuthService {
    let config = AuthConfig::builder()
        .methods(vec![AuthMethod::Password, AuthMethod::Email])
        .email(settings)
        .registration_open(true)
        .setup_token(SETUP)
        .build()
        .expect("valid");
    AuthService::new(fakes.ports(), config)
        .await
        .expect("starts")
}

fn settings() -> EmailConfig {
    EmailConfig::builder("https://app.example/auth/email", TEST_SECRET)
        .build()
        .expect("valid")
}

#[tokio::test]
async fn an_address_change_needs_a_recent_sign_in() {
    let fakes = Fakes::new();
    let auth = with_password(&fakes, settings()).await;
    let email = auth.email().expect("enabled").clone();
    let principal = signed_in(&auth, "root").await;
    assert!(principal.signed_in_at.is_some());
    // Ten minutes after the sign-in, the session still counts as recent.
    fakes.clock.advance(TimeDelta::minutes(10));
    let _ = email
        .change(&principal, JANE, &client())
        .await
        .expect("recent enough");
    fakes.clock.advance(TimeDelta::minutes(1));
    let error = email
        .change(&principal, "other@example.com", &client())
        .await
        .err()
        .expect("too old");
    assert!(matches!(error, AuthError::ReauthRequired), "{error:?}");
    assert_eq!(error.code(), "REAUTH_REQUIRED");
    assert_eq!(error.status(), 401);
    // A fresh sign-in is recent again.
    let fresh = auth
        .password()
        .expect("enabled")
        .login("root", PASSWORD.to_owned(), &client())
        .await
        .expect("signed in");
    let fresh = auth.verify(fresh.token.expose()).await.expect("session");
    let _ = email
        .change(&fresh, "other@example.com", &client())
        .await
        .expect("recent");
    // A caller whose sign-in time is unknown (a provider token checked on every request).
    let external = Principal::external(
        fresh.user_id,
        fresh.username.clone(),
        fresh.role,
        AuthMethod::Microsoft,
    );
    let error = email
        .change(&external, JANE, &client())
        .await
        .err()
        .expect("no known sign-in time");
    assert!(matches!(error, AuthError::ReauthRequired), "{error:?}");
    // Pending accounts cannot mail addresses at all.
    let pending = fresh.clone().pending(true);
    let error = email
        .change(&pending, JANE, &client())
        .await
        .err()
        .expect("pending");
    assert!(matches!(error, AuthError::AccountPending), "{error:?}");
}

#[tokio::test]
async fn address_changes_are_limited_per_account() {
    let fakes = Fakes::new();
    let auth = with_password(&fakes, settings()).await;
    let email = auth.email().expect("enabled").clone();
    let principal = signed_in(&auth, "root").await;
    // Each change goes to a new address, so only the per-account limit (5 an hour) holds.
    for number in 0..7 {
        email
            .change(
                &principal,
                &format!("someone{number}@example.com"),
                &client(),
            )
            .await
            .expect("started")
            .send()
            .await
            .expect("delivered or held back alike");
    }
    assert_eq!(fakes.mailer.sent().len(), 5);
    // Another account has its own budget.
    let other = signed_in(&auth, "other").await;
    email
        .change(&other, "someone9@example.com", &client())
        .await
        .expect("started")
        .send()
        .await
        .expect("delivered");
    assert_eq!(fakes.mailer.sent().len(), 6);
}

#[tokio::test]
async fn plus_addressed_variants_share_one_sending_limit() {
    let fakes = Fakes::new();
    let auth = start(&fakes, EmailAccounts::Open).await;
    let email = auth.email().expect("enabled").clone();
    for number in 0..7 {
        send(&email, &format!("jane+{number}@example.com")).await;
    }
    send(&email, JANE).await;
    assert_eq!(fakes.mailer.sent().len(), 5);
    // Only the limit is shared: each variant is its own address and account.
    let mail = last(&fakes, "jane+0@example.com");
    let signed = email
        .verify_code("jane+0@example.com", &code(&mail), &client())
        .await
        .expect("signed in");
    assert_eq!(
        signed.user.verified_email().map(Email::as_str),
        Some("jane+0@example.com")
    );
    // Other mailboxes are not affected.
    send(&email, "john@example.com").await;
    assert_eq!(fakes.mailer.sent().len(), 6);
}

#[tokio::test]
async fn codes_and_tokens_are_stored_as_keyed_hashes() {
    let fakes = Fakes::new();
    let auth = start(&fakes, EmailAccounts::Open).await;
    let email = auth.email().expect("enabled").clone();
    send(&email, JANE).await;
    let mail = last(&fakes, JANE);
    let stored = fakes.store.all_challenges().pop().expect("stored");
    // Neither the plain token hash nor any unkeyed hash of the code is stored.
    let plain = crate::ports::TokenIssuer::hash(fakes.tokens.as_ref(), &token(&mail));
    assert_ne!(stored.token_hash, plain);
    let code = read_code(mail.code()).expect("a code");
    let salt = crate::entities::ChallengeKey::SignIn(Email::new(JANE).expect("valid")).salt();
    let unkeyed = crate::ports::TokenIssuer::hash(fakes.tokens.as_ref(), &format!("{salt}:{code}"));
    assert_ne!(stored.code_hash, unkeyed);
}

const ROTATED: &str = "u8Rk2Lx7Pq1Wv5Nt9Yb3Hc6Gm0Df4Js2A";

#[tokio::test]
async fn a_rotated_secret_still_verifies_as_the_previous_one() {
    let fakes = Fakes::new();
    let before = start(&fakes, EmailAccounts::Open).await;
    let email = before.email().expect("enabled").clone();
    send(&email, JANE).await;
    let first = last(&fakes, JANE);
    send(&email, "john@example.com").await;
    let second = last(&fakes, "john@example.com");
    // The same store with a new secret and the old one as the previous: old challenges verify.
    let rotated = EmailConfig::builder("https://app.example/auth/email", ROTATED)
        .previous_secret(TEST_SECRET)
        .new_accounts(EmailAccounts::Open)
        .build()
        .expect("valid");
    let after = start_with(&fakes, &[AuthMethod::Email], rotated).await;
    let email = after.email().expect("enabled").clone();
    email
        .verify_code(JANE, &code(&first), &client())
        .await
        .expect("code under the previous secret");
    email
        .verify_token(&token(&second), &client())
        .await
        .expect("link under the previous secret");
    // New challenges use the new secret, and work once the previous one is dropped.
    send(&email, JANE).await;
    let fresh = last(&fakes, JANE);
    send(&email, "john@example.com").await;
    let stale = last(&fakes, "john@example.com");
    let only_new = EmailConfig::builder("https://app.example/auth/email", ROTATED)
        .new_accounts(EmailAccounts::Open)
        .build()
        .expect("valid");
    let later = start_with(&fakes, &[AuthMethod::Email], only_new).await;
    let email = later.email().expect("enabled").clone();
    email
        .verify_code(JANE, &code(&fresh), &client())
        .await
        .expect("code under the new secret");
    // A challenge issued under the new secret does not verify under another one.
    let other = EmailConfig::builder("https://app.example/auth/email", TEST_SECRET)
        .new_accounts(EmailAccounts::Open)
        .build()
        .expect("valid");
    let elsewhere = start_with(&fakes, &[AuthMethod::Email], other).await;
    let error = elsewhere
        .email()
        .expect("enabled")
        .verify_token(&token(&stale), &client())
        .await
        .expect_err("another secret");
    assert!(matches!(error, AuthError::InvalidCode), "{error:?}");
}
