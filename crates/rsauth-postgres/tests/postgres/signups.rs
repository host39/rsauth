//! `SqlxSignupRepository`: requests are stored only for pending accounts, replaced with their
//! tokens, found by either token while they work, deleted once, and gone with the account.

use rsauth_core::{
    AuthMethod, Email, RegisterPolicy, Role, SignupRepository, SignupRequest, Signups, TokenHash,
    User, UserPatch, UserRepository, Verdict,
};
use rsauth_postgres::{SqlxSignupRepository, SqlxUserRepository};
use sqlx::PgPool;

use crate::support::{at, create, credential, new_user};

fn hash(seed: u8) -> TokenHash {
    TokenHash::new([seed; TokenHash::LEN])
}

fn request(user: &User, seed: u8) -> SignupRequest {
    SignupRequest {
        user_id: user.id,
        method: AuthMethod::Password,
        email: Some(Email::new("jane@example.com").expect("valid")),
        verified: false,
        note: Some("Jane from accounting".to_owned()),
        approve_hash: hash(seed),
        reject_hash: hash(seed + 100),
        created_at: at(0),
        updated_at: at(0),
        expires_at: at(60),
    }
}

async fn pending(users: &SqlxUserRepository) -> User {
    users
        .register(
            new_user("jane", Role::User),
            credential("hash"),
            RegisterPolicy {
                registration: Signups::Pending,
                setup_token_ok: false,
            },
        )
        .await
        .expect("pending")
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn stores_finds_and_deletes_requests_of_pending_accounts(pool: PgPool) {
    let users = SqlxUserRepository::new(pool.clone());
    let signups = SqlxSignupRepository::new(pool);
    let admin = create(&users, "root", Role::Administrator).await;
    assert!(
        !signups.save(&request(&admin, 1)).await.expect("saves"),
        "active accounts have no request"
    );
    let jane = pending(&users).await;
    assert!(jane.is_pending());
    assert!(signups.save(&request(&jane, 1)).await.expect("saves"));
    let stored = signups.get(jane.id).await.expect("reads").expect("stored");
    assert_eq!(stored, request(&jane, 1));
    let (found, verdict) = signups
        .find(&hash(101), at(30))
        .await
        .expect("finds")
        .expect("found");
    assert_eq!(found.user_id, jane.id);
    assert_eq!(verdict, Verdict::Reject);
    assert!(
        signups
            .find(&hash(1), at(60))
            .await
            .expect("finds")
            .is_none(),
        "expired"
    );
    // A new request replaces the tokens.
    assert!(signups.save(&request(&jane, 2)).await.expect("saves"));
    assert!(
        signups
            .find(&hash(1), at(30))
            .await
            .expect("finds")
            .is_none()
    );
    let (_, verdict) = signups
        .find(&hash(2), at(30))
        .await
        .expect("finds")
        .expect("found");
    assert_eq!(verdict, Verdict::Approve);
    assert!(signups.delete(jane.id).await.expect("deletes"));
    assert!(!signups.delete(jane.id).await.expect("deletes"));
    // Gone with the account, and refused once it is approved.
    assert!(signups.save(&request(&jane, 3)).await.expect("saves"));
    let patch = UserPatch {
        approve: true,
        ..UserPatch::default()
    };
    users
        .update(jane.id, &patch, at(5))
        .await
        .expect("approves");
    assert!(!signups.save(&request(&jane, 4)).await.expect("saves"));
    users.delete(jane.id).await.expect("deletes");
    assert!(signups.get(jane.id).await.expect("reads").is_none());
}

#[sqlx::test(migrator = "rsauth_postgres::MIGRATOR")]
#[ignore = "requires Postgres: run make test-db"]
async fn administrators_are_active_ones_with_a_verified_address(pool: PgPool) {
    let users = SqlxUserRepository::new(pool.clone());
    let signups = SqlxSignupRepository::new(pool.clone());
    let admin = create(&users, "root", Role::Administrator).await;
    let other = create(&users, "other", Role::Administrator).await;
    create(&users, "plain", Role::User).await;
    assert!(signups.administrators().await.expect("reads").is_empty());
    for (id, email, verified) in [
        (admin.id, "root@example.com", true),
        (other.id, "other@example.com", false),
    ] {
        sqlx::query(
            "UPDATE auth.users SET email = $2, \
             email_verified_at = CASE WHEN $3 THEN now() END WHERE id = $1",
        )
        .bind(id.as_uuid())
        .bind(email)
        .bind(verified)
        .execute(&pool)
        .await
        .expect("updates");
    }
    let emails = signups.administrators().await.expect("reads");
    assert_eq!(
        emails.iter().map(Email::as_str).collect::<Vec<_>>(),
        ["root@example.com"]
    );
}
