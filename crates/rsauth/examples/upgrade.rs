//! The upgrade harness of CI (`scripts/check-upgrade.sh`, `make test-upgrade`), not an
//! integration example. It plays an application across a library upgrade:
//!
//! - `upgrade seed` recreates the database, runs this version's migrate step (the auth
//!   migrations, then an application table that references `auth.users (id)`), and writes sample
//!   data through the facade: accounts in every state, sessions, lockouts of an account and of an
//!   unknown username, accounts linked to Microsoft identities (pending and approved), and
//!   application rows. It records what it wrote in a manifest.
//! - `upgrade check` runs this version's migrate step on that database and checks, through the
//!   facade, that everything the manifest lists still works, and that email sign-in works on the
//!   upgraded schema (an administrator confirms an address and signs in with it).
//!
//! The upgrade job runs `seed` from the previous release tag and `check` from the current code,
//! so the command line, the variables, and the manifest are a contract between releases: `check`
//! must keep reading every manifest an older release wrote (`format` names the shape).
//!
//! - `RSAUTH_UPGRADE_DATABASE_URL`: the database. `seed` drops and recreates it, so its name
//!   must start with `rsauth_upgrade`.
//! - `RSAUTH_UPGRADE_MANIFEST`: the JSON file `seed` writes and `check` reads. It holds the
//!   sample passwords and session tokens; keep it out of anything shared.

use std::collections::HashMap;
use std::error::Error;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use rsauth::ports::{Identity, IdentityKey, IdentityVerifier, Provider};
use rsauth::{
    AuthConfig, AuthError, AuthResult, AuthService, ClientInfo, NewAccount, Page, PasswordService,
    Principal, Registration, Role, RsAuth, UserChanges, UserId,
};
use serde_json::{Value, json};
use sqlx::migrate::MigrateDatabase;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{PgPool, Postgres};

type Result<T = ()> = std::result::Result<T, Box<dyn Error>>;

const DATABASE_VAR: &str = "RSAUTH_UPGRADE_DATABASE_URL";
const MANIFEST_VAR: &str = "RSAUTH_UPGRADE_MANIFEST";

/// `seed` drops the database, so it refuses one whose name does not start with this.
const DATABASE_PREFIX: &str = "rsauth_upgrade";

/// The manifest shape this version writes. `check` reads this one and every older one: format 2
/// added `microsoft`.
const FORMAT: u64 = 2;

const SETUP_TOKEN: &str = "upgrade-setup-token-0123456789";
const WRONG_PASSWORD: &str = "not the right password";

/// Wrong passwords that lock an account (`AUTH_LOCKOUT_THRESHOLD` of the seed).
const LOCKOUT_THRESHOLD: usize = 2;

/// The sample accounts: username, role, and the state `seed` leaves them in. The first one
/// registers with the setup token and creates the others.
const ACCOUNTS: [(&str, Role, &str); 5] = [
    ("admin", Role::Administrator, "active"),
    ("manager", Role::Manager, "active"),
    ("member", Role::User, "active"),
    ("retired", Role::User, "disabled"),
    ("locked", Role::User, "locked"),
];

/// Usernames without an account that `seed` locks.
const UNKNOWN_LOCKED: [&str; 1] = ["ghost"];

/// The Microsoft tenant and application registration of the sample identities.
const MICROSOFT_TENANT: &str = "0a1b2c3d-0000-4000-8000-000000000001";
const MICROSOFT_CLIENT: &str = "0a1b2c3d-0000-4000-8000-000000000002";

/// Accounts a first Microsoft sign-in creates: object id, email, and whether `seed` approves it.
const MICROSOFT: [(&str, &str, bool); 2] = [
    (
        "0a1b2c3d-0000-4000-8000-0000000000a1",
        "entra.pending@example.com",
        false,
    ),
    (
        "0a1b2c3d-0000-4000-8000-0000000000a2",
        "entra.member@example.com",
        true,
    ),
];

/// Application rows: owner and name.
const WIDGETS: [(&str, &str); 3] = [
    ("member", "sprocket"),
    ("member", "gear"),
    ("admin", "flange"),
];

/// The application's own migration, after the auth ones: a table keyed by `auth.users (id)`.
const WIDGETS_TABLE: &str = "CREATE TABLE widgets (\
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(), \
    user_id uuid NOT NULL REFERENCES auth.users (id) ON DELETE CASCADE, \
    name text NOT NULL)";

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result {
    tracing_subscriber::fmt().init();
    let url = std::env::var(DATABASE_VAR)
        .map_err(|_| format!("upgrade.config.invalid {DATABASE_VAR}"))?;
    let manifest = PathBuf::from(
        std::env::var(MANIFEST_VAR)
            .map_err(|_| format!("upgrade.config.invalid {MANIFEST_VAR}"))?,
    );
    match std::env::args().nth(1).as_deref() {
        Some("seed") => seed(&url, &manifest).await,
        Some("check") => check(&url, &manifest).await,
        _ => Err("usage: upgrade seed|check".into()),
    }
}

/// Stands in for Microsoft: accepts `upgrade.<object id>` for the sample identities. Linking
/// depends only on the tenant and object id, so no signature is involved.
struct SampleVerifier;

#[async_trait]
impl IdentityVerifier for SampleVerifier {
    async fn verify(&self, token: &str, _now: DateTime<Utc>) -> AuthResult<Identity> {
        let subject = token
            .strip_prefix("upgrade.")
            .ok_or(AuthError::Unauthorized)?;
        let (_, email, _) = MICROSOFT
            .iter()
            .find(|(sample, _, _)| *sample == subject)
            .ok_or(AuthError::Unauthorized)?;
        let key = IdentityKey {
            provider: Provider::Microsoft,
            tenant: MICROSOFT_TENANT.to_owned(),
            subject: subject.to_owned(),
        };
        Ok(Identity::new(key, Some((*email).to_owned()), None))
    }
}

/// The facade on `pool` with both sign-in methods, Microsoft through [`SampleVerifier`].
async fn facade(pool: &PgPool, env: &[(&str, &str)]) -> Result<RsAuth> {
    let mut env: HashMap<&str, &str> = env.iter().copied().collect();
    env.insert("AUTH_METHODS", "password,microsoft");
    env.insert("AUTH_MICROSOFT_TENANT_ID", MICROSOFT_TENANT);
    env.insert("AUTH_MICROSOFT_CLIENT_ID", MICROSOFT_CLIENT);
    Ok(RsAuth::builder()
        .pool(pool.clone())
        .config(AuthConfig::parse(&env)?)
        .microsoft_verifier(Arc::new(SampleVerifier))
        .build()
        .await?)
}

fn passwords(auth: &RsAuth) -> Result<&PasswordService> {
    Ok(auth
        .password()
        .ok_or("upgrade.config.invalid password sign-in is off")?)
}

/// Every sample account signs in with its own password.
fn password(username: &str) -> String {
    format!("{username} sample password")
}

fn client() -> ClientInfo {
    ClientInfo::new(
        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
        "rsauth-upgrade/1",
    )
}

async fn connect(url: &str) -> Result<PgPool> {
    Ok(PgPoolOptions::new().max_connections(4).connect(url).await?)
}

/// The error code of a failed call, `None` when it succeeded.
fn code<T>(result: &AuthResult<T>) -> Option<&'static str> {
    result.as_ref().err().map(|error| error.code())
}

fn expect_code<T>(result: &AuthResult<T>, expected: &str, username: &str) -> Result {
    match code(result) {
        Some(found) if found == expected => Ok(()),
        found => Err(format!(
            "upgrade.check.failed sign-in of {username} answered {found:?}, expected {expected}"
        )
        .into()),
    }
}

/// Drops and recreates the database, which must be one made for this harness.
async fn reset(url: &str) -> Result {
    let options = PgConnectOptions::from_str(url)?;
    let name = options.get_database().unwrap_or_default();
    if !name.starts_with(DATABASE_PREFIX) {
        return Err(format!(
            "upgrade.config.invalid {DATABASE_VAR} names {name:?}: seed drops it, so the name must start with {DATABASE_PREFIX}"
        )
        .into());
    }
    if Postgres::database_exists(url).await? {
        Postgres::force_drop_database(url).await?;
    }
    Postgres::create_database(url).await?;
    Ok(())
}

async fn seed(url: &str, manifest: &Path) -> Result {
    reset(url).await?;
    let pool = connect(url).await?;
    rsauth::migrate(&pool).await?;
    sqlx::raw_sql(WIDGETS_TABLE).execute(&pool).await?;

    let threshold = LOCKOUT_THRESHOLD.to_string();
    let env = [
        ("AUTH_SETUP_TOKEN", SETUP_TOKEN),
        ("AUTH_LOCKOUT_THRESHOLD", threshold.as_str()),
        // Long enough that the locks still hold when `check` runs.
        ("AUTH_LOCKOUT_MINUTES", "720"),
    ];
    let auth = facade(&pool, &env).await?;
    let service = auth.service();
    let password_service = passwords(&auth)?;
    let client = client();

    let (first, _, _) = ACCOUNTS[0];
    let registered = password_service
        .register(
            Registration::new(first, "Sample administrator", password(first))?,
            Some(SETUP_TOKEN),
            &client,
        )
        .await?;
    let admin = service.verify(registered.token.expose()).await?;
    let mut ids = HashMap::from([(first, registered.user.id)]);
    let mut sessions = vec![json!({ "username": first, "token": registered.token.expose() })];
    for (username, role, state) in &ACCOUNTS[1..] {
        let account = NewAccount::new(username, "Sample account", password(username), *role)?;
        let user = auth.admin().create(&admin, account).await?;
        ids.insert(*username, user.id);
        match *state {
            "active" => {
                let signed = password_service
                    .login(username, password(username), &client)
                    .await?;
                sessions.push(json!({ "username": username, "token": signed.token.expose() }));
            }
            "disabled" => {
                let changes = UserChanges::new().disabled(true);
                auth.admin().update(&admin, user.id, changes).await?;
            }
            "locked" => lock(password_service, username, &client).await?,
            other => return Err(format!("upgrade.seed.failed unknown state {other}").into()),
        }
    }
    for username in UNKNOWN_LOCKED {
        lock(password_service, username, &client).await?;
    }
    let microsoft = seed_microsoft(service).await?;
    seed_widgets(&pool, &ids).await?;

    write(manifest, sessions, microsoft)?;
    pool.close().await;
    tracing::info!(version = rsauth::VERSION, "upgrade.seed.done");
    Ok(())
}

/// The application's rows, owned by the sample accounts in `ids`.
async fn seed_widgets(pool: &PgPool, ids: &HashMap<&str, UserId>) -> Result {
    for (owner, name) in WIDGETS {
        sqlx::query("INSERT INTO widgets (user_id, name) VALUES ($1::uuid, $2)")
            .bind(ids[owner].to_string())
            .bind(name)
            .execute(pool)
            .await?;
    }
    Ok(())
}

/// Writes the manifest of what `seed` stored.
fn write(manifest: &Path, sessions: Vec<Value>, microsoft: Vec<Value>) -> Result {
    let accounts: Vec<Value> = ACCOUNTS
        .iter()
        .map(|(username, role, state)| {
            json!({
                "username": username,
                "password": password(username),
                "role": role.as_str(),
                "state": state,
            })
        })
        .collect();
    let written = json!({
        "format": FORMAT,
        "version": rsauth::VERSION,
        "accounts": accounts,
        "sessions": sessions,
        "unknownLocked": UNKNOWN_LOCKED,
        "microsoft": microsoft,
        "widgets": WIDGETS.len(),
    });
    std::fs::write(manifest, serde_json::to_string_pretty(&written)?)?;
    Ok(())
}

/// Signs in the sample Microsoft identities (which creates their pending accounts) and approves
/// the ones [`MICROSOFT`] says. Returns their manifest entries.
async fn seed_microsoft(service: &AuthService) -> Result<Vec<Value>> {
    let mut entries = Vec::new();
    for (subject, _, approve) in MICROSOFT {
        let principal = service.identify(&format!("upgrade.{subject}")).await?;
        if approve {
            service.approve(principal.user_id).await?;
        }
        entries.push(json!({
            "subject": subject,
            "id": principal.user_id.to_string(),
            "username": principal.username.as_str(),
            "pending": !approve,
        }));
    }
    Ok(entries)
}

/// Fails sign-in until the lockout holds, then makes sure even the right password is refused.
async fn lock(service: &PasswordService, username: &str, client: &ClientInfo) -> Result {
    for _ in 0..LOCKOUT_THRESHOLD {
        let attempt = service
            .login(username, WRONG_PASSWORD.to_owned(), client)
            .await;
        if !matches!(
            code(&attempt),
            Some("INVALID_CREDENTIALS" | "ACCOUNT_LOCKED")
        ) {
            return Err(
                format!("upgrade.seed.failed wrong password of {username} was accepted").into(),
            );
        }
    }
    let refused = service.login(username, password(username), client).await;
    expect_code(&refused, "ACCOUNT_LOCKED", username)
}

/// The string field `key` of a manifest entry.
fn text<'a>(entry: &'a Value, key: &str) -> Result<&'a str> {
    entry[key]
        .as_str()
        .ok_or_else(|| format!("upgrade.check.failed manifest entry without {key}: {entry}").into())
}

fn entries(manifest: &Value, key: &str) -> Vec<Value> {
    manifest[key].as_array().cloned().unwrap_or_default()
}

async fn check(url: &str, manifest: &Path) -> Result {
    let manifest: Value = serde_json::from_str(&std::fs::read_to_string(manifest)?)?;
    let format = manifest["format"].as_u64();
    if !format.is_some_and(|format| (1..=FORMAT).contains(&format)) {
        return Err(format!("upgrade.check.failed unknown manifest format {format:?}").into());
    }
    let pool = connect(url).await?;
    rsauth::migrate(&pool).await?;
    let status = rsauth::schema_status(&pool).await?;
    assert!(status.is_current(), "auth schema after migrate: {status:?}");
    let auth = facade(&pool, &[]).await?;
    let service = auth.service();
    let password_service = passwords(&auth)?;
    let client = client();

    for session in entries(&manifest, "sessions") {
        let username = text(&session, "username")?;
        let principal = service
            .verify(text(&session, "token")?)
            .await
            .map_err(|error| format!("upgrade.check.failed session of {username}: {error}"))?;
        assert_eq!(principal.username.as_str(), username, "session owner");
    }
    let admin = check_accounts(service, password_service, &manifest, &client).await?;
    for username in entries(&manifest, "unknownLocked") {
        let username = username.as_str().unwrap_or_default();
        let attempt = password_service
            .login(username, WRONG_PASSWORD.to_owned(), &client)
            .await;
        expect_code(&attempt, "ACCOUNT_LOCKED", username)?;
    }
    check_microsoft(service, &manifest).await?;
    let (_, total) = auth.admin().list(&admin, Page::default()).await?;
    let accounts = entries(&manifest, "accounts").len() + entries(&manifest, "microsoft").len();
    assert_eq!(
        total,
        u64::try_from(accounts)?,
        "accounts after the upgrade"
    );
    check_email(&pool, &admin).await?;
    let widgets = manifest["widgets"].as_i64().unwrap_or_default();
    check_widgets(&auth, &admin, &pool, widgets).await?;

    pool.close().await;
    tracing::info!(
        seeded_by = manifest["version"].as_str().unwrap_or("unknown"),
        version = rsauth::VERSION,
        "upgrade.check.done"
    );
    Ok(())
}

/// The accounts linked to Microsoft identities still belong to them, with the same pending
/// state (format 2 and later).
async fn check_microsoft(service: &AuthService, manifest: &Value) -> Result {
    for identity in entries(manifest, "microsoft") {
        let subject = text(&identity, "subject")?;
        let principal = service
            .identify(&format!("upgrade.{subject}"))
            .await
            .map_err(|error| format!("upgrade.check.failed identity {subject}: {error}"))?;
        assert_eq!(
            principal.user_id.to_string(),
            text(&identity, "id")?,
            "linked account"
        );
        assert_eq!(
            principal.username.as_str(),
            text(&identity, "username")?,
            "username"
        );
        assert_eq!(
            Some(principal.pending),
            identity["pending"].as_bool(),
            "pending state of {subject}"
        );
    }
    Ok(())
}

/// Signs in to every account and checks its role and state. Returns an administrator.
async fn check_accounts(
    service: &AuthService,
    password_service: &PasswordService,
    manifest: &Value,
    client: &ClientInfo,
) -> Result<Principal> {
    let mut admin = None;
    for account in entries(manifest, "accounts") {
        let username = text(&account, "username")?;
        let attempt = password_service
            .login(username, text(&account, "password")?.to_owned(), client)
            .await;
        match text(&account, "state")? {
            "active" => {
                let signed = attempt.map_err(|error| {
                    format!("upgrade.check.failed sign-in of {username}: {error}")
                })?;
                assert_eq!(signed.user.role.as_str(), text(&account, "role")?, "role");
                let principal = service.verify(signed.token.expose()).await?;
                if principal.role == Role::Administrator {
                    admin.get_or_insert(principal);
                }
            }
            "disabled" => expect_code(&attempt, "FORBIDDEN", username)?,
            "locked" => expect_code(&attempt, "ACCOUNT_LOCKED", username)?,
            other => return Err(format!("upgrade.check.failed unknown state {other}").into()),
        }
    }
    admin.ok_or_else(|| "upgrade.check.failed no active administrator".into())
}

/// Email sign-in on the upgraded schema: the administrator, just signed in, confirms an address
/// by code and then signs in with it, and the challenges are counted by mailbox. Nothing an
/// older seed wrote is needed, so this runs for every manifest format.
async fn check_email(pool: &PgPool, admin: &Principal) -> Result {
    let env: HashMap<&str, &str> = [
        ("AUTH_METHODS", "password,email"),
        ("AUTH_SETUP_TOKEN", SETUP_TOKEN),
        ("AUTH_EMAIL_LINK_URL", "https://app.example/auth/email"),
        ("AUTH_EMAIL_SECRET", "Zq4Hk1Vb9zR7mT2xW8pL3nC6yF0dJ5sGa"),
    ]
    .into_iter()
    .collect();
    let mailer = Arc::new(rsauth::testing::FakeMailer::new());
    let auth = RsAuth::builder()
        .pool(pool.clone())
        .config(AuthConfig::parse(&env)?)
        .mailer(mailer.clone())
        .build()
        .await?;
    let email = auth
        .email()
        .ok_or("upgrade.config.invalid email sign-in is off")?;
    let address = "upgrade-admin+check@example.com";
    let client = client();
    email.change(admin, address, &client)?.send().await?;
    let mail = mailer
        .last(address)
        .ok_or("upgrade.check.failed no change mail")?;
    email.confirm(admin, mail.code(), &client).await?;
    email.start(address, &client)?.send().await?;
    let mail = mailer
        .last(address)
        .ok_or("upgrade.check.failed no sign-in mail")?;
    let signed = email
        .verify_code(address, mail.code(), &client)
        .await
        .map_err(|error| format!("upgrade.check.failed email sign-in: {error}"))?;
    assert_eq!(signed.user.id, admin.user_id, "email sign-in account");
    let mailboxes: Vec<String> =
        sqlx::query_scalar("SELECT DISTINCT mailbox FROM auth.email_challenges")
            .fetch_all(pool)
            .await?;
    assert_eq!(
        mailboxes,
        ["upgrade-admin@example.com"],
        "challenges count by mailbox"
    );
    Ok(())
}

/// The application's table still references `auth.users (id)`, keeps its rows, and loses an
/// account's rows when the library deletes that account.
async fn check_widgets(auth: &RsAuth, admin: &Principal, pool: &PgPool, expected: i64) -> Result {
    let references: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_constraint WHERE contype = 'f' \
         AND conrelid = 'widgets'::regclass AND confrelid = 'auth.users'::regclass",
    )
    .fetch_one(pool)
    .await?;
    assert_eq!(references, 1, "widgets references auth.users (id)");
    let owners: Vec<(String, i64)> = sqlx::query_as(
        "SELECT user_id::text, count(*) FROM widgets GROUP BY user_id ORDER BY user_id",
    )
    .fetch_all(pool)
    .await?;
    let total: i64 = owners.iter().map(|(_, count)| count).sum();
    assert_eq!(total, expected, "widgets after the upgrade");

    let (users, _) = auth.admin().list(admin, Page::default()).await?;
    let caller = admin.user_id.to_string();
    let Some((owner, owned)) = owners.iter().find(|(owner, _)| *owner != caller) else {
        return Ok(());
    };
    let user = users
        .iter()
        .find(|user| user.id.to_string() == *owner)
        .ok_or("upgrade.check.failed a widget owner is not listed")?;
    auth.admin().delete(admin, user.id).await?;
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM widgets")
        .fetch_one(pool)
        .await?;
    assert_eq!(left, total - owned, "widgets after deleting their owner");
    Ok(())
}
