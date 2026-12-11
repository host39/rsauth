//! `SqlxEmailRepository`: challenges are stored as hashes, superseded, limited per address,
//! redeemed once (also under concurrency), and counted on wrong codes; accounts are found by
//! verified email only, unique case-insensitively; and the email service runs end to end.

use std::sync::Arc;

use chrono::TimeDelta;
use rsauth_core::testing::{FakeMailer, Fakes};
use rsauth_core::{
    AuthConfig, AuthError, AuthMethod, AuthService, Challenge, ChallengeId, ChallengeKey, Email,
    EmailAccounts, EmailConfig, EmailRepository, Ports, Purpose, Role, TokenHash, UserId,
    UserRepository,
};
use rsauth_postgres::{SqlxEmailRepository, SqlxSessionRepository, SqlxUserRepository};
use sqlx::PgPool;
use tokio::task::JoinSet;

use crate::support::{at, create, new_user};

const JANE: &str = "jane@example.com";
const TEST_SECRET: &str = "Zq4Hk1Vb9zR7mT2xW8pL3nC6yF0dJ5sGa";

fn email(value: &str) -> Email {
    Email::new(value).expect("valid")
}

fn challenge(address: &str, seed: u8, minutes: i64) -> Challenge {
    Challenge {
        id: ChallengeId::generate(),
        email: email(address),
        purpose: Purpose::SignIn,
        user_id: None,
        code_hash: TokenHash::new([seed; TokenHash::LEN]),
        token_hash: TokenHash::new([seed.wrapping_add(100); TokenHash::LEN]),
        attempts: 0,
        created_at: at(minutes),
        expires_at: at(minutes + 15),
        consumed_at: None,
    }
}

fn code(seed: u8) -> TokenHash {
    TokenHash::new([seed; TokenHash::LEN])
}

fn key(address: &str) -> ChallengeKey {
    ChallengeKey::SignIn(email(address))
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn redeems_the_newest_challenge_once(pool: PgPool) {
    let emails = SqlxEmailRepository::new(pool.clone());
    assert!(
        emails
            .issue(&challenge(JANE, 1, 0), at(-60), 5)
            .await
            .expect("issued")
    );
    assert!(
        emails
            .issue(&challenge(JANE, 2, 1), at(-59), 5)
            .await
            .expect("issued")
    );
    // The first was superseded.
    let none = emails
        .redeem(&key(JANE), &[code(1)], at(2), 5)
        .await
        .expect("read");
    assert!(none.is_none());
    let redeemed = emails
        .redeem(&key(JANE), &[code(2)], at(2), 5)
        .await
        .expect("read")
        .expect("redeemed");
    assert_eq!(redeemed.consumed_at, Some(at(2)));
    assert_eq!(redeemed.email, email(JANE));
    assert!(
        emails
            .redeem(&key(JANE), &[code(2)], at(2), 5)
            .await
            .expect("read")
            .is_none()
    );
    // The link of a consumed challenge fails too.
    let token = TokenHash::new([102; TokenHash::LEN]);
    assert!(
        emails
            .redeem_link(Purpose::SignIn, &[token], at(2))
            .await
            .expect("read")
            .is_none()
    );
    // Only hashes are stored.
    let stored: Vec<Vec<u8>> = sqlx::query_scalar("SELECT code_hash FROM auth.email_challenges")
        .fetch_all(&pool)
        .await
        .expect("read");
    assert!(stored.iter().all(|hash| hash.len() == TokenHash::LEN));
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn counts_wrong_codes_and_ends_the_code(pool: PgPool) {
    let emails = SqlxEmailRepository::new(pool.clone());
    emails
        .issue(&challenge(JANE, 1, 0), at(-60), 5)
        .await
        .expect("issued");
    for _ in 0..3 {
        assert!(
            emails
                .redeem(&key(JANE), &[code(9)], at(1), 3)
                .await
                .expect("read")
                .is_none()
        );
    }
    let attempts: i32 = sqlx::query_scalar("SELECT attempts FROM auth.email_challenges")
        .fetch_one(&pool)
        .await
        .expect("read");
    assert_eq!(attempts, 3);
    assert!(
        emails
            .redeem(&key(JANE), &[code(1)], at(1), 3)
            .await
            .expect("read")
            .is_none()
    );
    // Wrong codes do not close the link: its token cannot be guessed.
    let token = TokenHash::new([101; TokenHash::LEN]);
    assert!(
        emails
            .redeem_link(Purpose::SignIn, &[token], at(1))
            .await
            .expect("read")
            .is_some()
    );
    // Expired challenges fail as well.
    emails
        .issue(&challenge(JANE, 3, 2), at(-58), 5)
        .await
        .expect("issued");
    assert!(
        emails
            .redeem(&key(JANE), &[code(3)], at(17), 3)
            .await
            .expect("read")
            .is_none()
    );
    let token = TokenHash::new([103; TokenHash::LEN]);
    assert!(
        emails
            .redeem_link(Purpose::SignIn, &[token], at(17))
            .await
            .expect("read")
            .is_none()
    );
    assert!(
        emails
            .redeem_link(Purpose::SignIn, &[token], at(16))
            .await
            .expect("read")
            .is_some()
    );
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn limits_challenges_per_address(pool: PgPool) {
    let emails = SqlxEmailRepository::new(pool.clone());
    for seed in 0..3 {
        let minutes = i64::from(seed);
        assert!(
            emails
                .issue(&challenge(JANE, seed, minutes), at(minutes - 60), 3)
                .await
                .expect("issued")
        );
    }
    assert!(
        !emails
            .issue(&challenge(JANE, 9, 3), at(-57), 3)
            .await
            .expect("read")
    );
    assert!(
        emails
            .issue(&challenge("john@example.com", 10, 3), at(-57), 3)
            .await
            .expect("another address")
    );
    // An hour after the first, there is room again.
    assert!(
        emails
            .issue(&challenge(JANE, 11, 60), at(0), 3)
            .await
            .expect("issued")
    );
    assert_eq!(emails.purge(at(18)).await.expect("purged"), 3);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn plus_addressed_variants_share_the_limit(pool: PgPool) {
    let emails = SqlxEmailRepository::new(pool.clone());
    // A row from before the `mailbox` column counts by its address.
    sqlx::query(concat!(
        "INSERT INTO auth.email_challenges (created_at, expires_at, attempts, id, code_hash, ",
        "token_hash, purpose, email) VALUES ($1, $2, 0, gen_random_uuid(), $3, $4, 'sign_in', $5)"
    ))
    .bind(at(0))
    .bind(at(15))
    .bind(vec![50u8; TokenHash::LEN])
    .bind(vec![150u8; TokenHash::LEN])
    .bind(JANE)
    .execute(&pool)
    .await
    .expect("legacy row");
    for (seed, address) in [(1, "jane+one@example.com"), (2, "jane+two@example.com")] {
        assert!(
            emails
                .issue(&challenge(address, seed, 1), at(-59), 3)
                .await
                .expect("issued")
        );
    }
    assert!(
        !emails
            .issue(&challenge("jane+three@example.com", 3, 2), at(-58), 3)
            .await
            .expect("read")
    );
    assert!(
        !emails
            .issue(&challenge(JANE, 4, 2), at(-58), 3)
            .await
            .expect("read")
    );
    assert!(
        emails
            .issue(&challenge("john+one@example.com", 5, 2), at(-58), 3)
            .await
            .expect("another mailbox")
    );
    // Each variant is still redeemed by its own address only.
    assert!(
        emails
            .redeem(&key("jane+two@example.com"), &[code(1)], at(3), 5)
            .await
            .expect("read")
            .is_none()
    );
    assert!(
        emails
            .redeem(&key("jane+two@example.com"), &[code(2)], at(3), 5)
            .await
            .expect("read")
            .is_some()
    );
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn limits_address_changes_per_account(pool: PgPool) {
    let users = SqlxUserRepository::new(pool.clone());
    let emails = SqlxEmailRepository::new(pool.clone());
    let alice = create(&users, "alice", Role::User).await;
    let change = |address: &str, seed: u8| Challenge {
        purpose: Purpose::Change,
        user_id: Some(alice.id),
        ..challenge(address, seed, 1)
    };
    for seed in 0..2 {
        let address = format!("someone{seed}@example.com");
        assert!(
            emails
                .issue(&change(&address, seed), at(-59), 2)
                .await
                .expect("issued")
        );
    }
    assert!(
        !emails
            .issue(&change("someone9@example.com", 9), at(-59), 2)
            .await
            .expect("read")
    );
    // Sign-in challenges of that address are not held back by the account's changes.
    assert!(
        emails
            .issue(&challenge("someone9@example.com", 10, 1), at(-59), 2)
            .await
            .expect("issued")
    );
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn redeems_a_token_by_any_accepted_hash(pool: PgPool) {
    let emails = SqlxEmailRepository::new(pool.clone());
    emails
        .issue(&challenge(JANE, 1, 0), at(-60), 5)
        .await
        .expect("issued");
    let stored = TokenHash::new([101; TokenHash::LEN]);
    let other = TokenHash::new([77; TokenHash::LEN]);
    assert!(
        emails
            .redeem_link(Purpose::SignIn, &[other], at(1))
            .await
            .expect("read")
            .is_none()
    );
    assert!(
        emails
            .redeem_link(Purpose::SignIn, &[other, stored], at(1))
            .await
            .expect("read")
            .is_some()
    );
    assert!(
        emails
            .redeem_link(Purpose::SignIn, &[], at(1))
            .await
            .expect("read")
            .is_none()
    );
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn concurrent_redemptions_succeed_once(pool: PgPool) {
    let emails = Arc::new(SqlxEmailRepository::new(pool.clone()));
    emails
        .issue(&challenge(JANE, 1, 0), at(-60), 5)
        .await
        .expect("issued");
    let mut tasks = JoinSet::new();
    for index in 0..4 {
        let emails = emails.clone();
        tasks.spawn(async move {
            if index % 2 == 0 {
                emails.redeem(&key(JANE), &[code(1)], at(1), 5).await
            } else {
                let token = TokenHash::new([101; TokenHash::LEN]);
                emails.redeem_link(Purpose::SignIn, &[token], at(1)).await
            }
        });
    }
    let redeemed = tasks
        .join_all()
        .await
        .into_iter()
        .filter(|result| matches!(result, Ok(Some(_))))
        .count();
    assert_eq!(redeemed, 1);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn finds_accounts_by_verified_email_only(pool: PgPool) {
    let users = SqlxUserRepository::new(pool.clone());
    let emails = SqlxEmailRepository::new(pool.clone());
    let alice = create(&users, "alice", Role::User).await;
    sqlx::query("UPDATE auth.users SET email = $2 WHERE id = $1")
        .bind(alice.id.as_uuid())
        .bind(JANE)
        .execute(&pool)
        .await
        .expect("unverified email");
    assert!(emails.account(&email(JANE)).await.expect("read").is_none());
    let verified = emails
        .verify(alice.id, &email(JANE), at(1))
        .await
        .expect("verified");
    assert_eq!(verified.verified_email(), Some(&email(JANE)));
    let found = emails
        .account(&email("JANE@example.com"))
        .await
        .expect("read");
    assert_eq!(found.map(|user| user.id), Some(alice.id));
    // Another account cannot verify the same address, in any letter case.
    let bob = create(&users, "bob", Role::User).await;
    let error = emails
        .verify(bob.id, &email(JANE), at(2))
        .await
        .expect_err("taken");
    assert!(matches!(error, AuthError::EmailTaken), "{error:?}");
    sqlx::query(
        "UPDATE auth.users SET email = 'Jane@Example.com', email_verified_at = now() WHERE id = $1",
    )
    .bind(bob.id.as_uuid())
    .execute(&pool)
    .await
    .expect_err("unique case-insensitively");
    let error = emails
        .verify(UserId::generate(), &email("other@example.com"), at(2))
        .await
        .expect_err("gone");
    assert!(matches!(error, AuthError::NotFound { .. }));
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn enrolls_one_account_per_address(pool: PgPool) {
    let emails = Arc::new(SqlxEmailRepository::new(pool.clone()));
    let mut tasks = JoinSet::new();
    for index in 0..4 {
        let emails = emails.clone();
        tasks.spawn(async move {
            emails
                .enroll(
                    new_user(&format!("jane_{index}"), Role::User),
                    &email(JANE),
                    true,
                )
                .await
        });
    }
    let results: Vec<_> = tasks
        .join_all()
        .await
        .into_iter()
        .map(|result| result.expect("enrolled"))
        .collect();
    assert_eq!(results.iter().filter(|(_, created)| *created).count(), 1);
    let id = results[0].0.id;
    assert!(results.iter().all(|(user, _)| user.id == id));
    let (user, _) = &results[0];
    assert!(user.is_pending());
    assert_eq!(user.verified_email(), Some(&email(JANE)));
    // A taken username is reported for the service to retry.
    let error = emails
        .enroll(
            new_user(user.username.as_str(), Role::User),
            &email("john@example.com"),
            false,
        )
        .await
        .expect_err("taken");
    assert!(matches!(error, AuthError::UsernameTaken));
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn change_challenges_belong_to_their_account(pool: PgPool) {
    let users = SqlxUserRepository::new(pool.clone());
    let emails = SqlxEmailRepository::new(pool.clone());
    let alice = create(&users, "alice", Role::User).await;
    let change = Challenge {
        purpose: Purpose::Change,
        user_id: Some(alice.id),
        ..challenge(JANE, 1, 0)
    };
    emails.issue(&change, at(-60), 5).await.expect("issued");
    // Not a sign-in challenge, by code or by link.
    assert!(
        emails
            .redeem(&key(JANE), &[code(1)], at(1), 5)
            .await
            .expect("read")
            .is_none()
    );
    let token = TokenHash::new([101; TokenHash::LEN]);
    assert!(
        emails
            .redeem_link(Purpose::SignIn, &[token], at(1))
            .await
            .expect("read")
            .is_none()
    );
    let other = ChallengeKey::Change(UserId::generate());
    assert!(
        emails
            .redeem(&other, &[code(1)], at(1), 5)
            .await
            .expect("read")
            .is_none()
    );
    let redeemed = emails
        .redeem(&ChallengeKey::Change(alice.id), &[code(1)], at(1), 5)
        .await
        .expect("read")
        .expect("redeemed");
    assert_eq!(redeemed.user_id, Some(alice.id));
    // Deleting the account deletes its challenges.
    users.delete(alice.id).await.expect("deleted");
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM auth.email_challenges")
        .fetch_one(&pool)
        .await
        .expect("read");
    assert_eq!(left, 0);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn recovery_challenges_belong_to_their_account(pool: PgPool) {
    let users = SqlxUserRepository::new(pool.clone());
    let emails = SqlxEmailRepository::new(pool.clone());
    let alice = create(&users, "alice", Role::User).await;
    let recover = |seed, minutes| Challenge {
        purpose: Purpose::Recover,
        user_id: Some(alice.id),
        ..challenge(JANE, seed, minutes)
    };
    emails
        .issue(&recover(1, 0), at(-60), 5)
        .await
        .expect("issued");
    emails
        .issue(&recover(2, 1), at(-59), 5)
        .await
        .expect("issued");
    // A recovery challenge without its account is refused by the schema.
    let orphan = Challenge {
        user_id: None,
        ..recover(3, 2)
    };
    assert!(emails.issue(&orphan, at(-58), 5).await.is_err());
    let token = |seed: u8| TokenHash::new([seed.wrapping_add(100); TokenHash::LEN]);
    // Neither a sign-in nor a change redeems it.
    assert!(
        emails
            .redeem_link(Purpose::SignIn, &[token(2)], at(2))
            .await
            .expect("read")
            .is_none()
    );
    assert!(
        emails
            .redeem_link(Purpose::Change, &[token(2)], at(2))
            .await
            .expect("read")
            .is_none()
    );
    assert!(
        emails
            .redeem(&ChallengeKey::Change(alice.id), &[code(2)], at(2), 5)
            .await
            .expect("read")
            .is_none()
    );
    // The first one was superseded by the second.
    assert!(
        emails
            .redeem_link(Purpose::Recover, &[token(1)], at(2))
            .await
            .expect("read")
            .is_none()
    );
    let redeemed = emails
        .redeem_link(Purpose::Recover, &[token(2)], at(2))
        .await
        .expect("read")
        .expect("redeemed");
    assert_eq!(redeemed.purpose, Purpose::Recover);
    assert_eq!(redeemed.user_id, Some(alice.id));
    assert!(
        emails
            .redeem_link(Purpose::Recover, &[token(2)], at(3))
            .await
            .expect("read")
            .is_none(),
        "used once"
    );
    emails
        .issue(&recover(4, 5), at(-55), 5)
        .await
        .expect("issued");
    let redeemed = emails
        .redeem(&ChallengeKey::Recover(alice.id), &[code(4)], at(6), 5)
        .await
        .expect("read")
        .expect("redeemed by code");
    assert_eq!(redeemed.purpose, Purpose::Recover);
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn signs_in_and_sets_up_by_email_end_to_end(pool: PgPool) {
    let fakes = Fakes::new();
    let emails = Arc::new(SqlxEmailRepository::new(pool.clone()));
    let ports = Ports::new(
        Arc::new(SqlxUserRepository::new(pool.clone())),
        Arc::new(SqlxSessionRepository::new(pool.clone())),
        fakes.hasher.clone(),
        fakes.tokens.clone(),
        fakes.clock.clone(),
    )
    .emails(emails)
    .mailer(fakes.mailer.clone())
    .keyed(fakes.tokens.clone());
    let settings = EmailConfig::builder("https://app.example/auth/email", TEST_SECRET)
        .new_accounts(EmailAccounts::Pending)
        .ttl(TimeDelta::minutes(10))
        .build()
        .expect("valid");
    let config = AuthConfig::builder()
        .methods(vec![AuthMethod::Email])
        .email(settings)
        .setup_token("setup-token-for-tests")
        .build()
        .expect("valid");
    let auth = AuthService::new(ports, config).await.expect("starts");
    let service = auth.email().expect("email").clone();
    let client = rsauth_core::ClientInfo::new(None, "test");
    service
        .start("Jane@Example.com", &client)
        .expect("started")
        .send()
        .await
        .expect("delivered");
    let mail = fakes.mailer.last(JANE).expect("mailed");
    let signed = service
        .verify_token(&FakeMailer::token(&mail).expect("token"), &client)
        .await
        .expect("signed in");
    assert!(signed.user.is_pending());
    let principal = auth.identify(signed.token.expose()).await.expect("session");
    assert_eq!(principal.method, AuthMethod::Email);
    let admin = service
        .setup(&principal, Some("setup-token-for-tests"))
        .await
        .expect("first administrator");
    assert_eq!(admin.role, Role::Administrator);
    assert!(auth.verify(signed.token.expose()).await.is_ok());
    assert_eq!(
        UserRepository::count(&SqlxUserRepository::new(pool.clone()))
            .await
            .expect("counted"),
        1
    );
}

/// Many wrong guesses at once never pass the attempt limit: after `max` wrong codes counted
/// in parallel, the right code no longer redeems.
#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn concurrent_wrong_guesses_never_pass_the_limit(pool: PgPool) {
    let emails = Arc::new(SqlxEmailRepository::new(pool.clone()));
    emails
        .issue(&challenge(JANE, 1, 0), at(-60), 5)
        .await
        .expect("issued");
    let mut tasks = JoinSet::new();
    for _ in 0..12 {
        let emails = emails.clone();
        tasks.spawn(async move { emails.redeem(&key(JANE), &[code(9)], at(1), 3).await });
    }
    for result in tasks.join_all().await {
        assert!(result.expect("read").is_none());
    }
    let attempts: i32 = sqlx::query_scalar("SELECT attempts FROM auth.email_challenges")
        .fetch_one(&pool)
        .await
        .expect("read");
    assert!(attempts >= 3, "{attempts}");
    assert!(
        emails
            .redeem(&key(JANE), &[code(1)], at(1), 3)
            .await
            .expect("read")
            .is_none(),
        "the challenge ended after the limit"
    );
}

/// A right and a wrong guess racing: the challenge is redeemed at most once, and a right
/// guess that lost to a wrong one is not counted as a second success.
#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn a_right_and_a_wrong_guess_racing_redeem_once(pool: PgPool) {
    let emails = Arc::new(SqlxEmailRepository::new(pool.clone()));
    emails
        .issue(&challenge(JANE, 1, 0), at(-60), 5)
        .await
        .expect("issued");
    let mut tasks = JoinSet::new();
    for index in 0..8 {
        let emails = emails.clone();
        let guess = if index % 2 == 0 { code(1) } else { code(9) };
        tasks.spawn(async move { emails.redeem(&key(JANE), &[guess], at(1), 5).await });
    }
    let redeemed = tasks
        .join_all()
        .await
        .into_iter()
        .filter(|result| matches!(result, Ok(Some(_))))
        .count();
    assert_eq!(redeemed, 1);
    assert!(
        emails
            .redeem(&key(JANE), &[code(1)], at(1), 5)
            .await
            .expect("read")
            .is_none(),
        "spent"
    );
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn recoveries_and_address_changes_have_their_own_budgets(pool: PgPool) {
    let users = SqlxUserRepository::new(pool.clone());
    let emails = SqlxEmailRepository::new(pool.clone());
    let alice = create(&users, "alice", Role::User).await;
    // A stranger asks for five recoveries of the account in an hour.
    for seed in 1..=5u8 {
        let recover = Challenge {
            purpose: Purpose::Recover,
            user_id: Some(alice.id),
            ..challenge(JANE, seed, i64::from(seed))
        };
        assert!(emails.issue(&recover, at(-60), 5).await.expect("issued"));
    }
    let more = Challenge {
        purpose: Purpose::Recover,
        user_id: Some(alice.id),
        ..challenge(JANE, 6, 6)
    };
    assert!(!emails.issue(&more, at(-60), 5).await.expect("limited"));
    // The owner can still confirm a new address.
    let change = Challenge {
        purpose: Purpose::Change,
        user_id: Some(alice.id),
        ..challenge("alice.new@example.com", 7, 7)
    };
    assert!(emails.issue(&change, at(-60), 5).await.expect("issued"));
}
