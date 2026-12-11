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
//!   upgraded schema (an administrator confirms an address and signs in with it), and that the
//!   key vault `seed` stored still verifies and unlocks with its passphrase, its recovery key,
//!   and (format 10 and later) its password slot with the export key of the owner's password,
//!   and still accepts a change, that the account `seed` gave an authenticator app still
//!   takes the second step (with a recovery code), that the OPAQUE account `seed` wrote
//!   still signs in with the export key it had, that a passkey `seed` registered for sign-in
//!   signs in without a username, and that a key registered as a second factor does not. Passwords are OPAQUE only: the classic passwords
//!   of a manifest before format 8 are gone after the upgrade, so `check` then only makes sure
//!   that no such password signs in and that the accounts and their factors are kept.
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
use rsauth::opaque::{ClientError, Login, Registration};
use rsauth::ports::{Identity, IdentityKey, IdentityVerifier, MfaCipher, MfaCrypto, Provider};
use rsauth::testing::{FAKE_PRESENT, FakeKeys};
use rsauth::vault::{
    Header, KdfParams, Keys, RecoveryKey, Secret, Slot, encoding, new_id, new_prf_salt, prf, unlock,
};
use rsauth::{
    AuthConfig, AuthError, AuthMethod, AuthResult, AuthService, ClientInfo, Invitee, KdfInput,
    NewVault, Page, Principal, Role, RsAuth, SignIn, SignedIn, SlotInput, User, UserChanges,
    UserId, Vault, VaultChange,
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
/// added `microsoft`, format 3 added `vault`, format 4 added `mfa`, format 5 added `passkeys`,
/// format 6 added `opaque`, format 7 added a security key slot bound to a relying party id
/// (`securityKeySlot`, `prfOutput`, `rpId`) to `vault`, and from format 8 every sample password
/// is an OPAQUE one (before, all but the `opaque` account's were classic, which the upgrade to
/// OPAQUE only drops). Format 9 added `signInKeys`, passkeys registered for sign-in. Format 10
/// added a password slot (`passwordSlot`, `exportKey`) to `vault`.
const FORMAT: u64 = 10;

/// The first format whose sample passwords are all OPAQUE.
const OPAQUE_FORMAT: u64 = 8;

/// The relying party id of the vault's security key slot.
const VAULT_RP_ID: &str = "vault.example.com";

/// The OPAQUE server setup of the harness (`AUTH_OPAQUE_SETUP`, test data): `seed` and `check`
/// must use the same one, since every OPAQUE record depends on it.
const OPAQUE_SETUP: &str = "JYECVYFdCsHAos_EmeuQGky0pZxZeRSlbmAHV0pzQr-a9aBpkT27OgG9NumxdzHu5fF8VksHEowaP4FKj4uqmRken_qYbJG0Lv_s1UH0nLu2S8Tke4oK1XQx6EokDvUF0nXdaUVu8uR-iL4-UJ8KQXd5LAPNofD0fQuEvjVs4Ss";

/// The account whose OPAQUE export key `seed` records (before format 8, the account it moved
/// from a classic password to OPAQUE).
const OPAQUE_ACCOUNT: &str = "oblivious";

/// The two-factor key of the harness (`AUTH_MFA_KEY`, test data): `seed` and `check` must use the
/// same one, since it encrypts the authenticator secrets.
const MFA_KEY: &str = "dXBncmFkZS1oYXJuZXNzLW1mYS1rZXktMzItYnl0ZSE";

/// The account `seed` gives an authenticator app and recovery codes.
const MFA_ACCOUNT: &str = "guarded";

/// The account `seed` gives a security key (its only primary factor) and recovery codes. The
/// harness registers and asserts it with `rsauth::testing::FakeKeys`, whose formats are part of
/// the contract between `seed` and `check`: the stored public key is what the fake's assertion
/// signs with.
const KEY_ACCOUNT: &str = "keyholder";

/// The account `seed` gives a passkey registered for sign-in (format 9 and later).
const SIGN_IN_ACCOUNT: &str = "passwordless";

/// The user verification flag of an assertion of `FakeKeys` (with `FAKE_PRESENT`).
const FAKE_VERIFIED: u8 = 4;

/// The relying party of the sample key.
const RP_ID: &str = "example.com";
const RP_ORIGIN: &str = "https://example.com";

const SETUP_TOKEN: &str = "upgrade-setup-token-0123456789";
const WRONG_PASSWORD: &str = "not the right password";

/// The sample vault's passphrase (test data; at least 12 characters).
const VAULT_PASSPHRASE: &str = "upgrade vault sample passphrase";

/// Wrong passwords that lock an account (`AUTH_LOCKOUT_THRESHOLD` of the seed).
const LOCKOUT_THRESHOLD: usize = 2;

/// The sample accounts: username, role, and the state `seed` leaves them in. The first one
/// registers with the setup token and invites the others, who enroll their passwords.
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

/// The facade on `pool` with both sign-in methods, Microsoft through [`SampleVerifier`], and
/// security keys through `FakeKeys`.
async fn facade(pool: &PgPool, env: &[(&str, &str)]) -> Result<RsAuth> {
    let mut env: HashMap<&str, &str> = env.iter().copied().collect();
    env.insert("AUTH_METHODS", "password,microsoft,passkey");
    env.insert("AUTH_VAULT", "true");
    env.insert("AUTH_MFA", "true");
    env.insert("AUTH_MFA_KEY", MFA_KEY);
    env.insert("AUTH_MFA_WEBAUTHN", "true");
    env.insert("AUTH_WEBAUTHN_RP_ID", RP_ID);
    env.insert("AUTH_WEBAUTHN_ORIGINS", RP_ORIGIN);
    env.insert("AUTH_MICROSOFT_TENANT_ID", MICROSOFT_TENANT);
    env.insert("AUTH_MICROSOFT_CLIENT_ID", MICROSOFT_CLIENT);
    env.insert("AUTH_OPAQUE_SETUP", OPAQUE_SETUP);
    Ok(RsAuth::builder()
        .pool(pool.clone())
        .config(AuthConfig::parse(&env)?)
        .microsoft_verifier(Arc::new(SampleVerifier))
        .webauthn_verifier(Arc::new(FakeKeys))
        .build()
        .await?)
}

/// Registers `username` with its sample password and the setup token over OPAQUE, with the
/// facade's Rust client. Returns the session and the export key of the password.
async fn register(auth: &RsAuth, username: &str) -> Result<(SignedIn, Vec<u8>)> {
    let opaque = auth
        .opaque()
        .ok_or("upgrade.config.invalid password sign-in is off")?;
    let secret = password(username);
    let (registration, request) = Registration::start(&secret)?;
    let step = opaque.register_start(username, &request).await?;
    let registered = registration.finish(&secret, &step.response)?;
    let signed = opaque
        .register_finish(
            step.token.expose(),
            username,
            Some(SETUP_TOKEN),
            &registered.upload,
            &client(),
        )
        .await?;
    Ok((signed, registered.export_key.to_vec()))
}

/// An account `admin` invites with `role`, which enrolls its sample password. Returns it with
/// the export key of the password.
async fn create(
    auth: &RsAuth,
    admin: &Principal,
    username: &str,
    role: Role,
) -> Result<(User, Vec<u8>)> {
    let opaque = auth
        .opaque()
        .ok_or("upgrade.config.invalid password sign-in is off")?;
    let invitee = Invitee::new(username, "Sample account", role)?;
    let enrollment = auth.admin().invite(admin, invitee).await?;
    let secret = password(username);
    let (registration, request) = Registration::start(&secret)?;
    let step = opaque
        .enroll_start(enrollment.token.expose(), &request)
        .await?;
    let registered = registration.finish(&secret, &step.response)?;
    opaque
        .enroll_finish(step.token.expose(), &registered.upload)
        .await?;
    Ok((enrollment.user, registered.export_key.to_vec()))
}

/// Signs in with `secret` over OPAQUE: the server's refusal, `Ok(None)` when the client finds
/// the password wrong (it then sends nothing, as a browser would), or the outcome.
async fn sign_in(
    auth: &RsAuth,
    username: &str,
    secret: &str,
) -> Result<AuthResult<Option<SignIn>>> {
    let opaque = auth
        .opaque()
        .ok_or("upgrade.config.invalid password sign-in is off")?;
    let client = client();
    let (login, request) = Login::start(secret)?;
    let step = match opaque.login_start(username, &request, &client).await {
        Ok(step) => step,
        Err(error) => return Ok(Err(error)),
    };
    let logged = match login.finish(secret, &step.response) {
        Ok(logged) => logged,
        Err(ClientError::Rejected) => return Ok(Ok(None)),
        Err(error) => return Err(error.into()),
    };
    Ok(opaque
        .login_finish(step.token.expose(), &logged.finalization, &client)
        .await
        .map(Some))
}

/// A sign-in with `secret` that must give a session without a second step.
async fn login(auth: &RsAuth, username: &str, secret: &str) -> Result<SignedIn> {
    match sign_in(auth, username, secret).await? {
        Ok(Some(SignIn::Session(signed))) => Ok(*signed),
        Ok(Some(_)) => Err(format!("upgrade.failed {username} needs a second step").into()),
        Ok(None) => Err(format!("upgrade.failed the password of {username} is wrong").into()),
        Err(error) => Err(format!("upgrade.failed sign-in of {username}: {error}").into()),
    }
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

fn expect_code<T: std::fmt::Debug>(
    result: &AuthResult<T>,
    expected: &str,
    username: &str,
) -> Result {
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

    let (first, _, _) = ACCOUNTS[0];
    let (registered, export_key) = register(&auth, first).await?;
    let admin = service.verify(registered.token.expose()).await?;
    let mut ids = HashMap::from([(first, registered.user.id)]);
    let mut sessions = vec![json!({ "username": first, "token": registered.token.expose() })];
    seed_accounts(&auth, &admin, &mut ids, &mut sessions).await?;
    lock_unknown(&auth).await?;
    let microsoft = seed_microsoft(service).await?;
    let vault = seed_vault(&auth, &admin, first, &export_key).await?;
    let mfa = seed_mfa(&auth, &admin).await?;
    let passkeys = seed_passkeys(&auth, &admin).await?;
    let sign_in_keys = seed_sign_in_keys(&auth, &admin).await?;
    let opaque = seed_opaque(&auth, &admin).await?;
    seed_widgets(&pool, &ids).await?;

    let factors = Factors {
        mfa,
        passkeys,
        sign_in_keys,
        opaque,
    };
    write(manifest, sessions, microsoft, vault, factors)?;
    pool.close().await;
    tracing::info!(version = rsauth::VERSION, "upgrade.seed.done");
    Ok(())
}

/// Creates the sample accounts after the first one and leaves each in its state, adding their
/// ids and the sessions of the active ones.
async fn seed_accounts(
    auth: &RsAuth,
    admin: &Principal,
    ids: &mut HashMap<&'static str, UserId>,
    sessions: &mut Vec<Value>,
) -> Result {
    for (username, role, state) in &ACCOUNTS[1..] {
        let (user, _) = create(auth, admin, username, *role).await?;
        ids.insert(*username, user.id);
        match *state {
            "active" => {
                let signed = login(auth, username, &password(username)).await?;
                sessions.push(json!({ "username": username, "token": signed.token.expose() }));
            }
            "disabled" => {
                let changes = UserChanges::new().disabled(true);
                auth.admin().update(admin, user.id, changes).await?;
            }
            "locked" => lock(auth, username).await?,
            other => return Err(format!("upgrade.seed.failed unknown state {other}").into()),
        }
    }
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

/// The manifest entries of the second factors `seed` stored.
struct Factors {
    mfa: Vec<Value>,
    passkeys: Vec<Value>,
    sign_in_keys: Vec<Value>,
    /// The account whose export key `seed` records (a password, written here to keep `write`
    /// short).
    opaque: Vec<Value>,
}

/// Writes the manifest of what `seed` stored.
fn write(
    manifest: &Path,
    sessions: Vec<Value>,
    microsoft: Vec<Value>,
    vault: Vec<Value>,
    factors: Factors,
) -> Result {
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
        "vault": vault,
        "mfa": factors.mfa,
        "passkeys": factors.passkeys,
        "signInKeys": factors.sign_in_keys,
        "opaque": factors.opaque,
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

/// Test randomness for the client library: a xorshift stream seeded from the clock.
fn random() -> impl FnMut(&mut [u8]) {
    let mut state = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0x9e37_79b9_7f4a_7c15, |elapsed| {
            u64::from(elapsed.subsec_nanos()) | 1
        });
    move |bytes: &mut [u8]| {
        for byte in bytes {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *byte = state.to_le_bytes()[0];
        }
    }
}

/// A client slot as the service takes it.
fn slot_input(slot: &Slot) -> Result<SlotInput> {
    let kind = serde_json::to_value(slot.kind)?;
    let input = SlotInput::new(
        slot.id.clone(),
        kind.as_str().unwrap_or_default(),
        slot.scheme.clone(),
        slot.label.clone(),
        slot.wrap.clone(),
    );
    let input = match (&slot.prf_salt, &slot.credential_id) {
        (Some(salt), Some(id)) => input.security_key(salt.clone(), id.clone()),
        _ => input,
    };
    let input = match &slot.rp_id {
        Some(rp_id) => input.rp_id(rp_id.clone()),
        None => input,
    };
    let input = match &slot.salt {
        Some(salt) => input.password(salt.clone()),
        None => input,
    };
    Ok(match &slot.kdf {
        Some(kdf) => input.kdf(KdfInput::new(
            kdf.alg.clone(),
            kdf.m,
            kdf.t,
            kdf.p,
            kdf.salt.clone(),
        )),
        None => input,
    })
}

/// The stored vault as the server's response carries it.
fn to_header(vault: &Vault) -> Result<Header> {
    let mut slots = Vec::new();
    for slot in &vault.slots {
        slots.push(Slot {
            id: slot.id.to_string(),
            kind: serde_json::from_value(json!(slot.kind.as_str()))?,
            scheme: slot.scheme.as_str().to_owned(),
            label: slot.label.as_str().to_owned(),
            wrap: slot.wrap.as_str().to_owned(),
            kdf: slot.kdf.as_ref().map(|kdf| KdfParams {
                alg: kdf.alg.clone(),
                m: kdf.memory,
                t: kdf.passes,
                p: kdf.lanes,
                salt: kdf.salt.as_str().to_owned(),
            }),
            prf_salt: slot.prf_salt.as_ref().map(|salt| salt.as_str().to_owned()),
            credential_id: slot.credential_id.as_ref().map(|id| id.as_str().to_owned()),
            rp_id: slot.rp_id.as_ref().map(|id| id.as_str().to_owned()),
            salt: slot.salt.as_ref().map(|salt| salt.as_str().to_owned()),
            stale: slot.stale,
        });
    }
    Ok(Header {
        kid: vault.kid.as_str().to_owned(),
        epoch: vault.epoch,
        verifier: vault.verifier.as_str().to_owned(),
        seal: vault.seal.as_str().to_owned(),
        slots,
    })
}

/// Creates the vault of `username` with the client library: a passphrase slot, a recovery key
/// slot, a security key slot bound to [`VAULT_RP_ID`] (with a made-up PRF output), and a password
/// slot from `export_key`, the export key of the account's password. Returns its manifest entry.
async fn seed_vault(
    auth: &RsAuth,
    caller: &Principal,
    username: &str,
    export_key: &[u8],
) -> Result<Vec<Value>> {
    let service = auth.vault().ok_or("upgrade.config.invalid vault is off")?;
    let mut random = random();
    let keys = Keys::generate(&mut random);
    let recovery = RecoveryKey::generate(&mut random);
    let (first, second, third, fourth) = (
        new_id(&mut random),
        new_id(&mut random),
        new_id(&mut random),
        new_id(&mut random),
    );
    let mut credential = [0u8; 32];
    random(&mut credential);
    let mut output = [0u8; 32];
    random(&mut output);
    let target = prf::Target::new(&credential, &new_prf_salt(&mut random))?;
    let slots = vec![
        keys.passphrase(&mut random, &first, "Passphrase", VAULT_PASSPHRASE)?,
        keys.recovery(&mut random, &second, "Paper", &recovery)?,
        keys.security_key(&mut random, &third, "Key", &target, &output, VAULT_RP_ID)?,
        keys.password(&mut random, &fourth, "Password", export_key)?,
    ];
    let request = keys.create(slots, 1)?;
    let inputs = request
        .slots
        .iter()
        .map(slot_input)
        .collect::<Result<Vec<_>>>()?;
    let vault = service
        .create(
            caller,
            NewVault::new(
                request.kid.clone(),
                request.verifier.clone(),
                request.seal.clone(),
                inputs,
            ),
        )
        .await?;
    keys.check(&to_header(&vault)?)?;
    Ok(vec![json!({
        "username": username,
        "id": caller.user_id.to_string(),
        "kid": vault.kid.as_str(),
        "epoch": vault.epoch,
        "passphrase": VAULT_PASSPHRASE,
        "passphraseSlot": first,
        "recoveryKey": recovery.format(),
        "recoverySlot": second,
        "securityKeySlot": third,
        "prfOutput": encoding::encode(&output),
        "rpId": VAULT_RP_ID,
        "passwordSlot": fourth,
        "exportKey": encoding::encode(export_key),
    })])
}

/// RFC 4648 base32 without padding, as `MfaService::begin` returns the secret.
fn base32(text: &str) -> Result<Vec<u8>> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut bits, mut count, mut bytes) = (0u32, 0, Vec::new());
    for char in text.bytes() {
        let value = ALPHABET
            .iter()
            .position(|symbol| *symbol == char)
            .ok_or("upgrade.seed.failed the secret is not base32")?;
        bits = (bits << 5) | u32::try_from(value)?;
        count += 5;
        if count >= 8 {
            count -= 8;
            bytes.push(u8::try_from((bits >> count) & 0xff)?);
        }
    }
    Ok(bytes)
}

/// The authenticator code of `secret` `offset` time steps from now (RFC 6238: HMAC-SHA1, six
/// digits, 30 seconds), as an authenticator app shows it.
fn totp(secret: &[u8], offset: i64) -> Result<String> {
    let step = Utc::now().timestamp().div_euclid(30) + offset;
    let mac = MfaCipher.hmac_sha1(secret, &step.to_be_bytes());
    let index = usize::from(mac[19] & 0x0f);
    let value = u32::from_be_bytes([mac[index], mac[index + 1], mac[index + 2], mac[index + 3]])
        & 0x7fff_ffff;
    Ok(format!("{:06}", value % 1_000_000))
}

/// Gives [`MFA_ACCOUNT`] an authenticator app and recovery codes. Returns its manifest entry.
async fn seed_mfa(auth: &RsAuth, admin: &Principal) -> Result<Vec<Value>> {
    let mfa = auth
        .mfa()
        .ok_or("upgrade.config.invalid two-factor is off")?;
    let client = client();
    create(auth, admin, MFA_ACCOUNT, Role::User).await?;
    let signed = login(auth, MFA_ACCOUNT, &password(MFA_ACCOUNT)).await?;
    let caller = auth.service().verify(signed.token.expose()).await?;
    let setup = mfa.begin(&caller).await?;
    let secret = base32(&setup.secret)?;
    mfa.confirm(&caller, &totp(&secret, 0)?, &client).await?;
    // The next step's code (inside the skew) proves the change right away.
    let caller = auth.service().verify(signed.token.expose()).await?;
    let codes = mfa.generate(&caller, &totp(&secret, 1)?, &client).await?;
    Ok(vec![json!({
        "username": MFA_ACCOUNT,
        "password": password(MFA_ACCOUNT),
        "id": caller.user_id.to_string(),
        "recoveryCodes": codes,
    })])
}

/// Gives [`KEY_ACCOUNT`] a security key and recovery codes, the codes proven by the key.
/// Returns its manifest entry.
async fn seed_passkeys(auth: &RsAuth, admin: &Principal) -> Result<Vec<Value>> {
    let mfa = auth
        .mfa()
        .ok_or("upgrade.config.invalid two-factor is off")?;
    let client = client();
    create(auth, admin, KEY_ACCOUNT, Role::User).await?;
    let signed = login(auth, KEY_ACCOUNT, &password(KEY_ACCOUNT)).await?;
    let caller = auth.service().verify(signed.token.expose()).await?;
    let (credential, public) = (
        b"upgrade-sample-key".as_slice(),
        b"upgrade-public-key".as_slice(),
    );
    let options = mfa.register_options(&caller, false).await?;
    let response = FakeKeys::attestation(credential, public, &options.challenge);
    let key = mfa
        .register(&caller, &response, Some("Sample key"), false)
        .await?;
    // Registering stepped the session up; the key proves the change.
    let caller = auth.service().verify(signed.token.expose()).await?;
    let options = mfa.step_up_options(&caller).await?;
    let assertion = FakeKeys::assertion(credential, public, &options.challenge, 1);
    let codes = mfa.generate(&caller, &assertion, &client).await?;
    Ok(vec![json!({
        "username": KEY_ACCOUNT,
        "password": password(KEY_ACCOUNT),
        "id": caller.user_id.to_string(),
        "keyId": key.id.to_string(),
        "label": key.label,
        "credentialId": encoding::encode(credential),
        "publicKey": encoding::encode(public),
        "signCount": 1,
        "recoveryCodes": codes,
    })])
}

/// Gives [`SIGN_IN_ACCOUNT`] a passkey registered for sign-in. Returns its manifest entry, with
/// the user handle the key holds.
async fn seed_sign_in_keys(auth: &RsAuth, admin: &Principal) -> Result<Vec<Value>> {
    let mfa = auth
        .mfa()
        .ok_or("upgrade.config.invalid two-factor is off")?;
    create(auth, admin, SIGN_IN_ACCOUNT, Role::User).await?;
    let signed = login(auth, SIGN_IN_ACCOUNT, &password(SIGN_IN_ACCOUNT)).await?;
    let caller = auth.service().verify(signed.token.expose()).await?;
    let (credential, public) = (
        b"upgrade-sign-in-key".as_slice(),
        b"upgrade-sign-in-public".as_slice(),
    );
    let options = mfa.register_options(&caller, true).await?;
    let response = FakeKeys::attestation(credential, public, &options.challenge);
    let key = mfa.register(&caller, &response, None, true).await?;
    Ok(vec![json!({
        "username": SIGN_IN_ACCOUNT,
        "password": password(SIGN_IN_ACCOUNT),
        "id": caller.user_id.to_string(),
        "keyId": key.id.to_string(),
        "credentialId": encoding::encode(credential),
        "publicKey": encoding::encode(public),
        "userHandle": encoding::encode(&options.user_handle),
        "signCount": 0,
    })])
}

/// Creates [`OPAQUE_ACCOUNT`], which enrolls its password with the facade's Rust client.
/// Returns its manifest entry, with the export key the password gives.
async fn seed_opaque(auth: &RsAuth, admin: &Principal) -> Result<Vec<Value>> {
    let (user, export_key) = create(auth, admin, OPAQUE_ACCOUNT, Role::User).await?;
    Ok(vec![json!({
        "username": OPAQUE_ACCOUNT,
        "password": password(OPAQUE_ACCOUNT),
        "id": user.id.to_string(),
        "exportKey": encoding::encode(&export_key),
    })])
}

/// Locks the usernames without an account.
async fn lock_unknown(auth: &RsAuth) -> Result {
    for username in UNKNOWN_LOCKED {
        lock(auth, username).await?;
    }
    Ok(())
}

/// Fails sign-in until the lockout holds, then makes sure even the right password is refused.
async fn lock(auth: &RsAuth, username: &str) -> Result {
    for _ in 0..LOCKOUT_THRESHOLD {
        let attempt = sign_in(auth, username, WRONG_PASSWORD).await?;
        if !matches!(attempt, Ok(None)) && code(&attempt) != Some("ACCOUNT_LOCKED") {
            return Err(
                format!("upgrade.seed.failed wrong password of {username} was accepted").into(),
            );
        }
    }
    let refused = sign_in(auth, username, &password(username)).await?;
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

/// Reads the manifest, checks its format, and migrates the database to the current schema.
async fn open(url: &str, manifest: &Path) -> Result<(PgPool, Value)> {
    let manifest: Value = serde_json::from_str(&std::fs::read_to_string(manifest)?)?;
    let format = manifest["format"].as_u64();
    if !format.is_some_and(|format| (1..=FORMAT).contains(&format)) {
        return Err(format!("upgrade.check.failed unknown manifest format {format:?}").into());
    }
    let pool = connect(url).await?;
    rsauth::migrate(&pool).await?;
    let status = rsauth::schema_status(&pool).await?;
    assert!(status.is_current(), "auth schema after migrate: {status:?}");
    Ok((pool, manifest))
}

async fn check(url: &str, manifest: &Path) -> Result {
    let (pool, manifest) = open(url, manifest).await?;
    let auth = facade(&pool, &[]).await?;
    let service = auth.service();

    check_sessions(service, &manifest).await?;
    let admin = check_accounts(&auth, &manifest).await?;
    check_unknown(&auth, &manifest).await?;
    check_microsoft(service, &manifest).await?;
    check_vault(&auth, &manifest).await?;
    check_mfa(&auth, &admin, &manifest).await?;
    check_passkeys(&auth, &admin, &manifest).await?;
    check_sign_in_keys(&auth, &manifest).await?;
    check_opaque(&auth, &manifest).await?;
    check_total(&auth, &admin, &manifest).await?;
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

/// No account was lost or added: every one the manifest lists, and no other.
async fn check_total(auth: &RsAuth, admin: &Principal, manifest: &Value) -> Result {
    let (_, total) = auth.admin().list(admin, Page::default()).await?;
    let accounts = entries(manifest, "accounts").len()
        + entries(manifest, "microsoft").len()
        + entries(manifest, "mfa").len()
        + entries(manifest, "passkeys").len()
        + entries(manifest, "signInKeys").len()
        + entries(manifest, "opaque").len();
    assert_eq!(
        total,
        u64::try_from(accounts)?,
        "accounts after the upgrade"
    );
    Ok(())
}

/// The usernames without an account are still locked.
async fn check_unknown(auth: &RsAuth, manifest: &Value) -> Result {
    for username in entries(manifest, "unknownLocked") {
        let username = username.as_str().unwrap_or_default();
        let attempt = sign_in(auth, username, WRONG_PASSWORD).await?;
        expect_code(&attempt, "ACCOUNT_LOCKED", username)?;
    }
    Ok(())
}

/// Whether the manifest's sample passwords are OPAQUE ones (format 8 and later). Older ones were
/// classic, which the upgrade drops.
fn opaque_passwords(manifest: &Value) -> bool {
    manifest["format"].as_u64() >= Some(OPAQUE_FORMAT)
}

/// A classic password of an older manifest no longer signs in: the account has no OPAQUE record,
/// so the client finds every password wrong.
async fn check_dropped(auth: &RsAuth, username: &str, secret: &str) -> Result {
    match sign_in(auth, username, secret).await? {
        Ok(None) => Ok(()),
        other => Err(format!(
            "upgrade.check.failed the dropped classic password of {username} answered {:?}",
            code(&other)
        )
        .into()),
    }
}

/// The two-factor summary of the stored account `id` of an entry, read by `admin`.
async fn summary(auth: &RsAuth, admin: &Principal, entry: &Value) -> Result<rsauth::MfaSummary> {
    let mfa = auth
        .mfa()
        .ok_or("upgrade.config.invalid two-factor is off")?;
    let id = text(entry, "id")?;
    let (users, _) = auth.admin().list(admin, Page::new(0, 100)).await?;
    let user = users
        .iter()
        .find(|user| user.id.to_string() == id)
        .ok_or_else(|| format!("upgrade.check.failed account {id} is gone"))?;
    Ok(mfa.summary(user, AuthMethod::Password).await?)
}

/// Every seeded session token still identifies its account.
async fn check_sessions(service: &AuthService, manifest: &Value) -> Result {
    for session in entries(manifest, "sessions") {
        let username = text(&session, "username")?;
        let principal = service
            .verify(text(&session, "token")?)
            .await
            .map_err(|error| format!("upgrade.check.failed session of {username}: {error}"))?;
        assert_eq!(principal.username.as_str(), username, "session owner");
    }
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

/// The key vault `seed` stored (format 3 and later) is unchanged, its seal verifies, it unlocks
/// with the passphrase and with the recovery key, and it still accepts a change.
/// From format 7: the security key slot `seed` stored is still bound to its relying party id, is
/// offered there, and unlocks with its PRF output.
fn check_vault_key(header: &Header, entry: &Value, keys: &Keys) -> Result {
    let Some(id) = entry["securityKeySlot"].as_str() else {
        return Ok(());
    };
    let rp_id = text(entry, "rpId")?;
    let slot = header
        .slots
        .iter()
        .find(|slot| slot.id == id)
        .ok_or_else(|| format!("slot {id} is gone"))?;
    if slot.rp_id.as_deref() != Some(rp_id) || !slot.serves(rp_id) {
        return Err(format!("slot {id} lost its relying party id {rp_id}").into());
    }
    if prf::Target::slots(rp_id, &header.slots)?.len() != 1 {
        return Err(format!("slot {id} is not offered at {rp_id}").into());
    }
    let output = encoding::decode(text(entry, "prfOutput")?, "prfOutput")?;
    let opened = unlock(header, id, &Secret::SecurityKey(&output), None, &[])?;
    if opened.key() != keys.key() {
        return Err(format!("slot {id} holds another key").into());
    }
    Ok(())
}

/// From format 10: the password slot `seed` stored is not stale (the owner's password did not
/// change), the owner's password still gives the export key it was made with, and the slot
/// unlocks with it.
async fn check_vault_password(
    auth: &RsAuth,
    header: &Header,
    entry: &Value,
    keys: &Keys,
) -> Result {
    let Some(id) = entry["passwordSlot"].as_str() else {
        return Ok(());
    };
    let slot = header
        .slots
        .iter()
        .find(|slot| slot.id == id)
        .ok_or_else(|| format!("slot {id} is gone"))?;
    if slot.stale {
        return Err(format!("slot {id} is reported stale").into());
    }
    let username = text(entry, "username")?;
    let opaque = auth
        .opaque()
        .ok_or("upgrade.config.invalid OPAQUE is off")?;
    let secret = password(username);
    let (started, request) = Login::start(&secret)?;
    let step = opaque.login_start(username, &request, &client()).await?;
    let logged = started.finish(&secret, &step.response)?;
    // Finish the sign-in, so its start does not count as a failure.
    opaque
        .login_finish(step.token.expose(), &logged.finalization, &client())
        .await?;
    let export_key = encoding::decode(text(entry, "exportKey")?, "exportKey")?;
    if *logged.export_key != export_key {
        return Err(format!("the export key of {username} changed").into());
    }
    let opened = unlock(header, id, &Secret::Password(&export_key), None, &[])?;
    if opened.key() != keys.key() {
        return Err(format!("slot {id} holds another key").into());
    }
    Ok(())
}

async fn check_vault(auth: &RsAuth, manifest: &Value) -> Result {
    for entry in entries(manifest, "vault") {
        let username = text(&entry, "username")?;
        let failed = |what: &str, error: &dyn std::fmt::Display| {
            format!("upgrade.check.failed vault of {username} {what}: {error}")
        };
        let service = auth.vault().ok_or("upgrade.config.invalid vault is off")?;
        let token = entries(manifest, "sessions")
            .iter()
            .find(|session| session["username"].as_str() == Some(username))
            .and_then(|session| session["token"].as_str().map(str::to_owned))
            .ok_or_else(|| {
                format!("upgrade.check.failed no session of {username} for its vault")
            })?;
        let caller = auth.service().verify(&token).await?;
        assert_eq!(
            caller.user_id.to_string(),
            text(&entry, "id")?,
            "vault owner"
        );
        let stored = service
            .get(&caller)
            .await
            .map_err(|error| failed("is missing", &error))?;
        let header = to_header(&stored)?;
        assert_eq!(header.kid, text(&entry, "kid")?, "vault key id");
        assert_eq!(
            Some(header.epoch),
            entry["epoch"].as_i64(),
            "vault epoch of {username}"
        );
        let (passphrase, recovery) = (
            text(&entry, "passphraseSlot")?,
            text(&entry, "recoverySlot")?,
        );
        for id in [passphrase, recovery] {
            if !header.slots.iter().any(|slot| slot.id == id) {
                return Err(
                    format!("upgrade.check.failed vault slot {id} of {username} is gone").into(),
                );
            }
        }
        let by_passphrase = unlock(
            &header,
            passphrase,
            &Secret::Passphrase(text(&entry, "passphrase")?),
            None,
            &[],
        )
        .map_err(|error| failed("does not unlock with its passphrase", &error))?;
        let key = RecoveryKey::parse(text(&entry, "recoveryKey")?)?;
        let by_recovery = unlock(
            &header,
            recovery,
            &Secret::RecoveryKey(&key),
            Some(header.epoch),
            &[],
        )
        .map_err(|error| failed("does not unlock with its recovery key", &error))?;
        assert_eq!(
            by_passphrase.key(),
            by_recovery.key(),
            "both slots hold the data key"
        );
        by_passphrase.check(&header)?;
        check_vault_key(&header, &entry, &by_passphrase)
            .map_err(|error| failed("security key slot", &error))?;
        check_vault_password(auth, &header, &entry, &by_passphrase)
            .await
            .map_err(|error| failed("password slot", &error))?;

        let added = by_passphrase.recovery(&mut random(), &new_id(&mut random()), "Spare", &key)?;
        let (change, expected) = by_passphrase
            .change(&header, Some(header.epoch))
            .insert(added)
            .finish()?;
        let mut request = VaultChange::new(change.epoch, change.proof.clone(), change.seal.clone());
        for slot in &change.add {
            request = request.insert(slot_input(slot)?);
        }
        let changed = service
            .change(&caller, request)
            .await
            .map_err(|error| failed("refuses a change", &error))?;
        assert_eq!(to_header(&changed)?, expected, "vault after the change");
    }
    Ok(())
}

/// The account with an authenticator app (format 4 and later) keeps it and its recovery codes.
/// From format 8 it still needs its second step: the password answers a challenge, and an
/// unused recovery code finishes the sign-in with an `aal2` session.
async fn check_mfa(auth: &RsAuth, admin: &Principal, manifest: &Value) -> Result {
    let mfa = auth
        .mfa()
        .ok_or("upgrade.config.invalid two-factor is off")?;
    let client = client();
    for entry in entries(manifest, "mfa") {
        let username = text(&entry, "username")?;
        let password = text(&entry, "password")?;
        let codes = entries(&entry, "recoveryCodes");
        if !opaque_passwords(manifest) {
            check_dropped(auth, username, password).await?;
            let summary = summary(auth, admin, &entry).await?;
            assert!(
                summary.factors.contains(&rsauth::FactorKind::Totp),
                "the authenticator of {username}"
            );
            assert_eq!(
                usize::try_from(summary.recovery_codes)?,
                codes.len(),
                "recovery codes of {username}"
            );
            continue;
        }
        let outcome = sign_in(auth, username, password)
            .await?
            .map_err(|error| format!("upgrade.check.failed sign-in of {username}: {error}"))?
            .ok_or_else(|| format!("upgrade.check.failed the password of {username} is wrong"))?;
        let SignIn::MfaRequired(step) = outcome else {
            return Err(
                format!("upgrade.check.failed {username} signed in with one factor").into(),
            );
        };
        let code = codes
            .first()
            .and_then(Value::as_str)
            .ok_or_else(|| format!("upgrade.check.failed no recovery code of {username}"))?;
        let signed = mfa
            .verify(step.challenge.expose(), code, &client)
            .await
            .map_err(|error| format!("upgrade.check.failed second step of {username}: {error}"))?;
        assert_eq!(signed.user.id.to_string(), text(&entry, "id")?, "account");
        assert_eq!(
            signed.session.methods,
            [AuthMethod::Password, AuthMethod::RecoveryCode],
            "methods of the second step"
        );
        let summary = mfa.summary(&signed.user, AuthMethod::Password).await?;
        assert_eq!(
            usize::try_from(summary.recovery_codes)?,
            codes.len() - 1,
            "recovery codes left for {username}"
        );
    }
    Ok(())
}

/// The OPAQUE account (format 6 and later) signs in with its password, with the export key it
/// had.
async fn check_opaque(auth: &RsAuth, manifest: &Value) -> Result {
    let client = client();
    for entry in entries(manifest, "opaque") {
        let opaque = auth
            .opaque()
            .ok_or("upgrade.config.invalid OPAQUE is off")?;
        let username = text(&entry, "username")?;
        let secret = text(&entry, "password")?;
        let (login, request) = Login::start(secret)?;
        let step = opaque.login_start(username, &request, &client).await?;
        let logged = login.finish(secret, &step.response)?;
        let outcome = opaque
            .login_finish(step.token.expose(), &logged.finalization, &client)
            .await?;
        let signed = outcome
            .session()
            .ok_or("upgrade.check.failed OPAQUE sign-in asked for a second step")?;
        if signed.user.id.to_string() != text(&entry, "id")? {
            return Err(format!("upgrade.check.failed OPAQUE sign-in of {username}").into());
        }
        if encoding::encode(&logged.export_key) != text(&entry, "exportKey")? {
            return Err(format!("upgrade.check.failed export key of {username} changed").into());
        }
    }
    Ok(())
}

/// The account with a security key (format 5 and later) keeps it and its recovery codes. From
/// format 8 it still needs its second step, the options allow its key, an assertion with a
/// higher signature counter finishes the sign-in with an `aal2` session, and the key is listed.
async fn check_passkeys(auth: &RsAuth, admin: &Principal, manifest: &Value) -> Result {
    let mfa = auth
        .mfa()
        .ok_or("upgrade.config.invalid two-factor is off")?;
    let client = client();
    for entry in entries(manifest, "passkeys") {
        let username = text(&entry, "username")?;
        let failed = |what: &str, error: &dyn std::fmt::Display| {
            format!("upgrade.check.failed key of {username} {what}: {error}")
        };
        if !opaque_passwords(manifest) {
            check_dropped(auth, username, text(&entry, "password")?).await?;
            let summary = summary(auth, admin, &entry).await?;
            assert!(
                summary.factors.contains(&rsauth::FactorKind::WebAuthn),
                "the key of {username}"
            );
            assert_eq!(
                usize::try_from(summary.recovery_codes)?,
                entries(&entry, "recoveryCodes").len(),
                "recovery codes of {username}"
            );
            continue;
        }
        let outcome = sign_in(auth, username, text(&entry, "password")?)
            .await?
            .map_err(|error| failed("sign-in", &error))?
            .ok_or_else(|| failed("sign-in", &"the password is wrong"))?;
        let SignIn::MfaRequired(step) = outcome else {
            return Err(
                format!("upgrade.check.failed {username} signed in with one factor").into(),
            );
        };
        let credential = encoding::decode(text(&entry, "credentialId")?, "credentialId")?;
        let public = encoding::decode(text(&entry, "publicKey")?, "publicKey")?;
        let options = mfa
            .sign_in_options(step.challenge.expose(), &client)
            .await
            .map_err(|error| failed("has no options", &error))?;
        assert!(
            options.allow.iter().any(|key| key.id == credential),
            "the options of {username} allow its key"
        );
        let count = entry["signCount"].as_u64().unwrap_or_default() + 1;
        let assertion = FakeKeys::assertion(
            &credential,
            &public,
            &options.challenge,
            u32::try_from(count)?,
        );
        let signed = mfa
            .verify(step.challenge.expose(), &assertion, &client)
            .await
            .map_err(|error| failed("does not sign in", &error))?;
        assert_eq!(signed.user.id.to_string(), text(&entry, "id")?, "account");
        assert_eq!(
            signed.session.methods,
            [AuthMethod::Password, AuthMethod::WebAuthn],
            "methods of the second step"
        );
        let caller = auth.service().verify(signed.token.expose()).await?;
        let keys = mfa.passkeys(&caller).await?;
        let key = keys
            .iter()
            .find(|key| key.id.to_string() == text(&entry, "keyId").unwrap_or_default())
            .ok_or_else(|| format!("upgrade.check.failed key of {username} is not listed"))?;
        assert_eq!(key.label, text(&entry, "label")?, "label");
        assert_eq!(u64::from(key.sign_count), count, "signature counter");
        let summary = mfa.summary(&signed.user, AuthMethod::Password).await?;
        assert_eq!(
            usize::try_from(summary.recovery_codes)?,
            entries(&entry, "recoveryCodes").len(),
            "recovery codes of {username}"
        );
    }
    Ok(())
}

/// Tries the usernameless sign-in of a passkey: a fresh ceremony, then an assertion with the user
/// verification flag and `handle`.
async fn passkey_sign_in(
    auth: &RsAuth,
    credential: &[u8],
    public: &[u8],
    handle: Vec<u8>,
    count: u32,
) -> Result<AuthResult<SignedIn>> {
    let passkey = auth
        .passkey()
        .ok_or("upgrade.config.invalid passkey sign-in is off")?;
    let start = passkey.begin(&client()).await?;
    let mut assertion = FakeKeys::flagged(
        credential,
        public,
        &start.options.challenge,
        count,
        FAKE_PRESENT | FAKE_VERIFIED,
    );
    assertion.user_handle = Some(handle);
    Ok(passkey
        .finish(start.token.expose(), &assertion, &client())
        .await)
}

/// The 16 bytes of an account id in its hyphenated text form: the user handle of a key
/// registered before passkey sign-in.
fn id_bytes(id: &str) -> Result<Vec<u8>> {
    let hex: Vec<u8> = id.bytes().filter(|byte| *byte != b'-').collect();
    if hex.len() != 32 {
        return Err(format!("upgrade.check.failed account id {id}").into());
    }
    let pairs = (0..16).map(|index| {
        let pair = std::str::from_utf8(&hex[index * 2..index * 2 + 2]).unwrap_or_default();
        u8::from_str_radix(pair, 16)
    });
    Ok(pairs.collect::<std::result::Result<Vec<u8>, _>>()?)
}

/// A key registered as a second factor (every one `passkeys` lists) does not sign in on its own,
/// and from format 9 the sign-in passkey of `signInKeys` does, at the second assurance level.
async fn check_sign_in_keys(auth: &RsAuth, manifest: &Value) -> Result {
    for entry in entries(manifest, "passkeys") {
        let username = text(&entry, "username")?;
        let credential = encoding::decode(text(&entry, "credentialId")?, "credentialId")?;
        let public = encoding::decode(text(&entry, "publicKey")?, "publicKey")?;
        let handle = id_bytes(text(&entry, "id")?)?;
        let attempt = passkey_sign_in(auth, &credential, &public, handle, u32::MAX).await?;
        expect_code(&attempt, "PASSKEY_REJECTED", username)?;
    }
    for entry in entries(manifest, "signInKeys") {
        let username = text(&entry, "username")?;
        let credential = encoding::decode(text(&entry, "credentialId")?, "credentialId")?;
        let public = encoding::decode(text(&entry, "publicKey")?, "publicKey")?;
        let handle = encoding::decode(text(&entry, "userHandle")?, "userHandle")?;
        let count = entry["signCount"].as_u64().unwrap_or_default() + 1;
        let signed = passkey_sign_in(auth, &credential, &public, handle, u32::try_from(count)?)
            .await?
            .map_err(|error| format!("upgrade.check.failed passkey of {username}: {error}"))?;
        assert_eq!(signed.user.id.to_string(), text(&entry, "id")?, "account");
        assert_eq!(
            signed.session.methods,
            [AuthMethod::Passkey],
            "methods of a passkey sign-in"
        );
    }
    Ok(())
}

/// Checks every account's role and state, and returns an administrator. From format 8 each
/// signs in with its password (or is refused in its state); before, the account list shows the
/// states, no dropped classic password signs in, and the administrator comes from its session.
async fn check_accounts(auth: &RsAuth, manifest: &Value) -> Result<Principal> {
    if !opaque_passwords(manifest) {
        return check_listed(auth, manifest).await;
    }
    let mut admin = None;
    for account in entries(manifest, "accounts") {
        let username = text(&account, "username")?;
        let attempt = sign_in(auth, username, text(&account, "password")?).await?;
        match text(&account, "state")? {
            "active" => {
                let Ok(Some(SignIn::Session(signed))) = attempt else {
                    return Err(format!(
                        "upgrade.check.failed sign-in of {username} answered {:?}",
                        code(&attempt)
                    )
                    .into());
                };
                assert_eq!(signed.user.role.as_str(), text(&account, "role")?, "role");
                let principal = auth.service().verify(signed.token.expose()).await?;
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

/// [`check_accounts`] for a manifest of classic passwords (before format 8).
async fn check_listed(auth: &RsAuth, manifest: &Value) -> Result<Principal> {
    let mut admin = None;
    for session in entries(manifest, "sessions") {
        let principal = auth.service().verify(text(&session, "token")?).await?;
        if principal.role == Role::Administrator {
            admin.get_or_insert(principal);
        }
    }
    let admin: Principal = admin.ok_or("upgrade.check.failed no administrator session")?;
    let (users, _) = auth.admin().list(&admin, Page::new(0, 100)).await?;
    for account in entries(manifest, "accounts") {
        let username = text(&account, "username")?;
        let user = users
            .iter()
            .find(|user| user.username.as_str() == username)
            .ok_or_else(|| format!("upgrade.check.failed account {username} is gone"))?;
        assert_eq!(user.role.as_str(), text(&account, "role")?, "role");
        match text(&account, "state")? {
            "active" => check_dropped(auth, username, text(&account, "password")?).await?,
            "disabled" => assert!(user.is_disabled(), "{username} is disabled"),
            "locked" => {
                let attempt = sign_in(auth, username, text(&account, "password")?).await?;
                expect_code(&attempt, "ACCOUNT_LOCKED", username)?;
            }
            other => return Err(format!("upgrade.check.failed unknown state {other}").into()),
        }
    }
    Ok(admin)
}

/// Email sign-in on the upgraded schema: the administrator, just signed in, confirms an address
/// by code and then signs in with it, and the challenges are counted by mailbox. Nothing an
/// older seed wrote is needed, so this runs for every manifest format.
async fn check_email(pool: &PgPool, admin: &Principal) -> Result {
    let env: HashMap<&str, &str> = [
        ("AUTH_METHODS", "password,email"),
        ("AUTH_SETUP_TOKEN", SETUP_TOKEN),
        ("AUTH_OPAQUE_SETUP", OPAQUE_SETUP),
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
    email.change(admin, address, &client).await?.send().await?;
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
