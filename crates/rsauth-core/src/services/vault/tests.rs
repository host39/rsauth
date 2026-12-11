use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, TimeDelta, Utc};

use super::*;
use crate::config::AuthConfig;
use crate::services::AuthService;
use crate::services::fixture::Harness;
use crate::testing::Fakes;
use crate::values::VaultScheme;
use crate::values::base64::encode;

const PASSPHRASE_SLOT: &str = "0195a2b4-7c1d-7e3f-8a9b-000000000001";
const RECOVERY_SLOT: &str = "0195a2b4-7c1d-7e3f-8a9b-000000000002";
const KEY_SLOT: &str = "0195a2b4-7c1d-7e3f-8a9b-000000000003";
const PASSWORD_SLOT: &str = "0195a2b4-7c1d-7e3f-8a9b-000000000004";

struct Setup {
    harness: Harness,
    vault: Arc<VaultService>,
    caller: Principal,
}

async fn setup() -> Setup {
    let harness = Harness::with(AuthConfig::builder().vault(true)).await;
    let vault = harness.auth.vault().expect("vault on").clone();
    let caller = harness.root().await;
    Setup {
        harness,
        vault,
        caller,
    }
}

fn wrap(byte: u8) -> String {
    format!("{}.{}", encode(&[byte; 24]), encode(&[byte; 48]))
}

fn seal(byte: u8) -> String {
    encode(&[byte; 32])
}

fn kid(byte: u8) -> String {
    encode(&[byte; 16])
}

fn proof(byte: u8) -> String {
    encode(&[byte; 32])
}

/// The verifier of [`proof`]`(byte)` under the fake digest.
fn verifier(byte: u8) -> String {
    encode(&Fakes::new().tokens.sha256(&[byte; 32]))
}

fn passphrase(id: &str, byte: u8) -> SlotInput {
    SlotInput::new(id, "passphrase", "rsauth/v1", "Passphrase", wrap(byte)).kdf(KdfInput::new(
        "argon2id",
        65536,
        10,
        1,
        encode(&[byte; 16]),
    ))
}

fn recovery(id: &str, byte: u8) -> SlotInput {
    SlotInput::new(id, "recovery_key", "rsauth/v1", "Recovery key", wrap(byte))
}

fn security_key(id: &str, byte: u8) -> SlotInput {
    SlotInput::new(id, "security_key", "rsauth/v1", "Blue key", wrap(byte))
        .security_key(encode(&[byte; 32]), encode(&[byte; 64]))
        .rp_id("example.com")
}

fn password(id: &str, byte: u8) -> SlotInput {
    SlotInput::new(id, "password", "rsauth/v1", "Password", wrap(byte))
        .password(encode(&[byte; 32]))
}

fn slot_id(index: usize) -> String {
    format!("0195a2b4-7c1d-7e3f-8a9b-{index:012x}")
}

fn new_vault() -> NewVault {
    NewVault::new(
        "rsauth/v1",
        kid(1),
        verifier(1),
        seal(1),
        vec![recovery(RECOVERY_SLOT, 2), passphrase(PASSPHRASE_SLOT, 1)],
    )
}

async fn created() -> Setup {
    let setup = setup().await;
    setup
        .vault
        .create(&setup.caller, new_vault())
        .await
        .expect("created");
    setup
}

fn field(error: &AuthError) -> &str {
    match error {
        AuthError::Validation { field, .. } => field,
        other => panic!("expected a validation error, got {other:?}"),
    }
}

#[tokio::test]
async fn creates_a_vault_at_epoch_one() {
    let setup = setup().await;
    assert_eq!(
        setup
            .vault
            .status(setup.caller.user_id)
            .await
            .expect("read"),
        None
    );
    let vault = setup
        .vault
        .create(&setup.caller, new_vault())
        .await
        .expect("created");
    assert_eq!(vault.epoch, 1);
    assert_eq!(vault.kid.as_str(), kid(1));
    let ids: Vec<_> = vault.slots.iter().map(|slot| slot.id.to_string()).collect();
    assert_eq!(ids, [PASSPHRASE_SLOT, RECOVERY_SLOT], "sorted by id");
    let stored = setup.vault.get(&setup.caller).await.expect("stored");
    assert_eq!(stored, vault);
    let status = setup
        .vault
        .status(setup.caller.user_id)
        .await
        .expect("read")
        .expect("on");
    assert_eq!(status, VaultStatus::new(vault.kid, 1));
}

#[tokio::test]
async fn creating_needs_a_recent_sign_in() {
    let setup = setup().await;
    setup.harness.fakes.clock.advance(TimeDelta::minutes(11));
    let error = setup
        .vault
        .create(&setup.caller, new_vault())
        .await
        .expect_err("stale");
    assert!(matches!(error, AuthError::ReauthRequired));
}

#[tokio::test]
async fn a_second_vault_is_refused() {
    let setup = created().await;
    let error = setup
        .vault
        .create(&setup.caller, new_vault())
        .await
        .expect_err("exists");
    assert!(matches!(error, AuthError::VaultExists));
}

#[tokio::test]
async fn pending_accounts_are_refused() {
    let setup = setup().await;
    let pending = setup.caller.clone().pending(true);
    let error = setup
        .vault
        .create(&pending, new_vault())
        .await
        .expect_err("pending");
    assert!(matches!(error, AuthError::AccountPending));
    let error = setup.vault.get(&pending).await.expect_err("pending");
    assert!(matches!(error, AuthError::AccountPending));
}

#[tokio::test]
async fn reading_a_missing_vault_fails() {
    let setup = setup().await;
    let error = setup.vault.get(&setup.caller).await.expect_err("missing");
    assert!(matches!(error, AuthError::VaultMissing));
    let change = VaultChange::new(1, proof(1), seal(2)).remove(RECOVERY_SLOT);
    let error = setup
        .vault
        .change(&setup.caller, change)
        .await
        .expect_err("missing");
    assert!(matches!(error, AuthError::VaultMissing));
}

#[tokio::test]
async fn slot_sets_are_checked_on_create() {
    let setup = setup().await;
    let cases: Vec<(Vec<SlotInput>, &str)> = vec![
        (vec![], "slots"),
        (
            vec![passphrase(PASSPHRASE_SLOT, 1), passphrase(RECOVERY_SLOT, 2)],
            "slots",
        ),
        (
            vec![recovery(RECOVERY_SLOT, 1), recovery(RECOVERY_SLOT, 2)],
            "slots",
        ),
        (
            vec![security_key(KEY_SLOT, 1), security_key(RECOVERY_SLOT, 1)],
            "slots",
        ),
        (
            (0..11)
                .map(|index| recovery(&slot_id(index + 1), 1))
                .collect(),
            "slots",
        ),
        (
            vec![SlotInput::new(
                PASSPHRASE_SLOT,
                "passphrase",
                "rsauth/v1",
                "",
                wrap(1),
            )],
            "slots[0].kdf",
        ),
        (
            vec![recovery(RECOVERY_SLOT, 1).kdf(KdfInput::new(
                "argon2id",
                65536,
                10,
                1,
                encode(&[1; 16]),
            ))],
            "slots[0].kdf",
        ),
        (
            vec![SlotInput::new(
                KEY_SLOT,
                "security_key",
                "rsauth/v1",
                "",
                wrap(1),
            )],
            "slots[0].prfSalt",
        ),
        (
            vec![recovery(RECOVERY_SLOT, 1).security_key(encode(&[1; 32]), encode(&[1; 8]))],
            "slots[0].prfSalt",
        ),
        (
            vec![passphrase(PASSPHRASE_SLOT, 1).kdf(KdfInput::new(
                "argon2id",
                1024,
                10,
                1,
                encode(&[1; 16]),
            ))],
            "slots[0].kdf.m",
        ),
        (
            vec![passphrase(PASSPHRASE_SLOT, 1).kdf(KdfInput::new(
                "argon2id",
                47103,
                1,
                1,
                encode(&[1; 16]),
            ))],
            "slots[0].kdf.t",
        ),
        (
            vec![recovery(RECOVERY_SLOT, 1).rp_id("example.com")],
            "slots[0].rpId",
        ),
        (
            vec![
                SlotInput::new(KEY_SLOT, "security_key", "rsauth/v1", "Key", wrap(1))
                    .security_key(encode(&[1; 32]), encode(&[1; 64])),
            ],
            "slots[0].rpId",
        ),
        (
            vec![security_key(KEY_SLOT, 1).rp_id("https://example.com")],
            "slots[0].rpId",
        ),
        (
            vec![security_key(KEY_SLOT, 1).rp_id("Example.com")],
            "slots[0].rpId",
        ),
        (
            vec![SlotInput::new(
                RECOVERY_SLOT,
                "prf",
                "rsauth/v1",
                "",
                wrap(1),
            )],
            "slots[0].kind",
        ),
        (
            vec![SlotInput::new(
                "not-a-uuid",
                "recovery_key",
                "rsauth/v1",
                "",
                wrap(1),
            )],
            "slots[0].id",
        ),
        (
            vec![SlotInput::new(
                RECOVERY_SLOT,
                "recovery_key",
                "rsauth/v1",
                "",
                "x.y",
            )],
            "slots[0].wrap",
        ),
    ];
    for (slots, expected) in cases {
        let input = NewVault::new("rsauth/v1", kid(1), verifier(1), seal(1), slots);
        let error = setup
            .vault
            .create(&setup.caller, input)
            .await
            .expect_err(expected);
        assert_eq!(field(&error), expected);
    }
    let error = setup
        .vault
        .create(
            &setup.caller,
            NewVault::new(
                "rsauth/v1",
                "short",
                verifier(1),
                seal(1),
                vec![recovery(RECOVERY_SLOT, 1)],
            ),
        )
        .await
        .expect_err("kid");
    assert_eq!(field(&error), "kid");
    assert_eq!(
        setup
            .vault
            .status(setup.caller.user_id)
            .await
            .expect("read"),
        None
    );
}

/// A security key slot keeps the relying party id it was sent with, and one without it is
/// refused.
#[tokio::test]
async fn security_key_slots_store_their_relying_party() {
    let setup = setup().await;
    let other = "0195a2b4-7c1d-7e3f-8a9b-000000000004";
    let input = NewVault::new(
        "rsauth/v1",
        kid(1),
        verifier(1),
        seal(1),
        vec![
            security_key(KEY_SLOT, 1).rp_id("vault.example.com"),
            security_key(other, 2).rp_id("example.org"),
        ],
    );
    let vault = setup
        .vault
        .create(&setup.caller, input)
        .await
        .expect("created");
    let stored = setup.vault.get(&setup.caller).await.expect("stored");
    assert_eq!(stored, vault);
    let rp_ids: Vec<_> = stored
        .slots
        .iter()
        .map(|slot| slot.rp_id.as_ref().map(RpId::as_str))
        .collect();
    assert_eq!(rp_ids, [Some("vault.example.com"), Some("example.org")]);
    let fresh = self::setup().await;
    let error = fresh
        .vault
        .create(
            &fresh.caller,
            NewVault::new(
                "rsauth/v1",
                kid(1),
                verifier(1),
                seal(1),
                vec![
                    SlotInput::new(other, "security_key", "rsauth/v1", "Key", wrap(2))
                        .security_key(encode(&[2; 32]), encode(&[2; 64])),
                ],
            ),
        )
        .await
        .expect_err("no relying party");
    assert_eq!(field(&error), "slots[0].rpId");
}

#[tokio::test]
async fn new_passphrase_slots_meet_the_argon2_floor() {
    let weak = |scheme: &str, m: u32, t: u32| {
        SlotInput::new(PASSPHRASE_SLOT, "passphrase", scheme, "Passphrase", wrap(1))
            .kdf(KdfInput::new("argon2id", m, t, 1, encode(&[1; 16])))
    };
    // OWASP's weakest settings and stronger pass, whatever the scheme.
    for (slot, accepted) in [
        (weak("rsauth/v1", 19 * 1024, 2), true),
        (weak("rsauth/v1", 46 * 1024, 1), true),
        (weak("rsauth/v1", 46 * 1024 - 1, 1), false),
        (weak("rsauth/v1", 19 * 1024, 1), false),
        (weak("example/v1", 19 * 1024, 1), false),
    ] {
        let setup = setup().await;
        let result = setup
            .vault
            .create(
                &setup.caller,
                NewVault::new("rsauth/v1", kid(1), verifier(1), seal(1), vec![slot]),
            )
            .await;
        match result {
            Ok(_) => assert!(accepted),
            Err(error) => {
                assert!(!accepted);
                assert_eq!(field(&error), "slots[0].kdf.t");
            }
        }
    }
    // A change that adds or replaces a passphrase slot is held to the same floor.
    let setup = created().await;
    let change = VaultChange::new(1, proof(1), seal(2)).replace(weak("rsauth/v1", 19 * 1024, 1));
    let error = setup
        .vault
        .change(&setup.caller, change)
        .await
        .expect_err("weak");
    assert_eq!(field(&error), "replace[0].kdf.t");
}

#[tokio::test]
async fn a_full_vault_is_accepted() {
    let setup = setup().await;
    let mut slots = vec![passphrase(PASSPHRASE_SLOT, 1)];
    slots.extend((0..10).map(|index| recovery(&slot_id(100 + index), 2)));
    slots.extend((0..10).map(|index| security_key(&slot_id(200 + index), index as u8 + 10)));
    let vault = setup
        .vault
        .create(
            &setup.caller,
            NewVault::new("rsauth/v1", kid(1), verifier(1), seal(1), slots),
        )
        .await
        .expect("21 slots");
    assert_eq!(vault.slots.len(), 21);
}

#[tokio::test]
async fn changes_need_the_proof() {
    let setup = created().await;
    let change = VaultChange::new(1, proof(9), seal(2)).remove(RECOVERY_SLOT);
    let error = setup
        .vault
        .change(&setup.caller, change)
        .await
        .expect_err("wrong proof");
    assert!(matches!(error, AuthError::ProofInvalid));
    let error = setup
        .vault
        .disable(&setup.caller, 1, &proof(9))
        .await
        .expect_err("wrong proof");
    assert!(matches!(error, AuthError::ProofInvalid));
    let error = setup
        .vault
        .disable(&setup.caller, 1, "short")
        .await
        .expect_err("bad proof");
    assert_eq!(field(&error), "proof");
    assert_eq!(setup.vault.get(&setup.caller).await.expect("kept").epoch, 1);
}

#[tokio::test]
async fn stale_epochs_conflict() {
    let setup = created().await;
    let first = VaultChange::new(1, proof(1), seal(2)).insert(security_key(KEY_SLOT, 3));
    setup
        .vault
        .change(&setup.caller, first)
        .await
        .expect("first device");
    let second = VaultChange::new(1, proof(1), seal(3)).remove(RECOVERY_SLOT);
    let error = setup
        .vault
        .change(&setup.caller, second)
        .await
        .expect_err("stale");
    assert!(matches!(error, AuthError::VaultConflict));
    let error = setup
        .vault
        .disable(&setup.caller, 1, &proof(1))
        .await
        .expect_err("stale");
    assert!(matches!(error, AuthError::VaultConflict));
    let vault = setup.vault.get(&setup.caller).await.expect("kept");
    assert_eq!(vault.epoch, 2);
    assert_eq!(vault.slots.len(), 3);
}

#[tokio::test]
async fn changes_add_replace_and_remove_at_once() {
    let setup = created().await;
    setup
        .vault
        .used(&setup.caller, PASSPHRASE_SLOT)
        .await
        .expect("used");
    let before = setup.vault.get(&setup.caller).await.expect("stored");
    setup.harness.fakes.clock.advance(TimeDelta::minutes(30));
    let change = VaultChange::new(1, proof(1), seal(5))
        .remove(RECOVERY_SLOT)
        .replace(passphrase(PASSPHRASE_SLOT, 7))
        .insert(security_key(KEY_SLOT, 3));
    let vault = setup
        .vault
        .change(&setup.caller, change)
        .await
        .expect("changed");
    assert_eq!(vault.epoch, 2);
    assert_eq!(vault.seal.as_str(), seal(5));
    assert_eq!(vault.kid, before.kid, "the key stays");
    let ids: Vec<_> = vault.slots.iter().map(|slot| slot.id.to_string()).collect();
    assert_eq!(ids, [PASSPHRASE_SLOT, KEY_SLOT]);
    let rewrapped = &vault.slots[0];
    assert_eq!(rewrapped.wrap.as_str(), wrap(7));
    assert_eq!(rewrapped.last_used_at, before.slots[0].last_used_at);
    assert_eq!(rewrapped.created_at, before.slots[0].created_at);
    assert!(rewrapped.updated_at > before.slots[0].updated_at);
    assert_eq!(setup.vault.get(&setup.caller).await.expect("stored"), vault);
}

#[tokio::test]
async fn changes_keep_the_rules() {
    let setup = created().await;
    let cases: Vec<(VaultChange, &str)> = vec![
        (VaultChange::new(1, proof(1), seal(2)), "change"),
        (
            VaultChange::new(1, proof(1), seal(2)).insert(passphrase(KEY_SLOT, 3)),
            "slots",
        ),
        (
            VaultChange::new(1, proof(1), seal(2)).insert(recovery(RECOVERY_SLOT, 3)),
            "add[0].id",
        ),
        (
            VaultChange::new(1, proof(1), seal(2)).replace(recovery(PASSPHRASE_SLOT, 3)),
            "replace[0].kind",
        ),
        (
            VaultChange::new(1, proof(1), seal(2))
                .remove(RECOVERY_SLOT)
                .insert(recovery(RECOVERY_SLOT, 3)),
            "add[0].id",
        ),
        (
            VaultChange::new(1, proof(1), seal(2)).remove("bad"),
            "remove[0]",
        ),
        (
            VaultChange::new(1, proof(1), "bad").remove(RECOVERY_SLOT),
            "seal",
        ),
    ];
    for (change, expected) in cases {
        let error = setup
            .vault
            .change(&setup.caller, change)
            .await
            .expect_err(expected);
        assert_eq!(field(&error), expected);
    }
    let missing = VaultChange::new(1, proof(1), seal(2)).remove(KEY_SLOT);
    let error = setup
        .vault
        .change(&setup.caller, missing)
        .await
        .expect_err("missing");
    assert!(matches!(error, AuthError::NotFound { entity: "Slot" }));
    let missing = VaultChange::new(1, proof(1), seal(2)).replace(security_key(KEY_SLOT, 1));
    let error = setup
        .vault
        .change(&setup.caller, missing)
        .await
        .expect_err("missing");
    assert!(matches!(error, AuthError::NotFound { entity: "Slot" }));
    assert_eq!(setup.vault.get(&setup.caller).await.expect("kept").epoch, 1);
}

#[tokio::test]
async fn the_last_slot_stays() {
    let setup = created().await;
    let change = VaultChange::new(1, proof(1), seal(2))
        .remove(RECOVERY_SLOT)
        .remove(PASSPHRASE_SLOT);
    let error = setup
        .vault
        .change(&setup.caller, change)
        .await
        .expect_err("last");
    assert!(matches!(error, AuthError::LastSlot));
    let change = VaultChange::new(1, proof(1), seal(2)).remove(RECOVERY_SLOT);
    let vault = setup
        .vault
        .change(&setup.caller, change)
        .await
        .expect("one left");
    assert_eq!(vault.slots.len(), 1);
}

/// The header's scheme is checked on creation and rotation (ADR-018): only `rsauth/v1`.
#[tokio::test]
async fn unknown_vault_schemes_are_refused() {
    let setup = setup().await;
    let mut input = new_vault();
    input.scheme = "rsauth/v2".to_owned();
    let error = setup
        .vault
        .create(&setup.caller, input)
        .await
        .expect_err("unknown scheme");
    assert_eq!(field(&error), "scheme");
    let setup = created().await;
    assert_eq!(
        setup.vault.get(&setup.caller).await.expect("read").scheme,
        VaultScheme::RsAuthV1
    );
    let rotation = Rotation::new(
        1,
        proof(1),
        NewVault::new(
            "",
            kid(2),
            verifier(2),
            seal(2),
            vec![recovery(KEY_SLOT, 4)],
        ),
    );
    let error = setup
        .vault
        .rotate(&setup.caller, rotation)
        .await
        .expect_err("no scheme");
    assert_eq!(field(&error), "vault.scheme");
}

#[tokio::test]
async fn rotation_replaces_the_key() {
    let setup = created().await;
    let same = Rotation::new(
        1,
        proof(1),
        NewVault::new(
            "rsauth/v1",
            kid(1),
            verifier(2),
            seal(2),
            vec![recovery(KEY_SLOT, 4)],
        ),
    );
    let error = setup
        .vault
        .rotate(&setup.caller, same)
        .await
        .expect_err("same kid");
    assert_eq!(field(&error), "vault.kid");
    let rotation = Rotation::new(
        1,
        proof(1),
        NewVault::new(
            "rsauth/v1",
            kid(2),
            verifier(2),
            seal(2),
            vec![recovery(KEY_SLOT, 4)],
        ),
    );
    let vault = setup
        .vault
        .rotate(&setup.caller, rotation)
        .await
        .expect("rotated");
    assert_eq!(vault.epoch, 2);
    assert_eq!(vault.kid.as_str(), kid(2));
    assert_eq!(vault.slots.len(), 1);
    // The old key's proof no longer works; the new one does.
    let error = setup
        .vault
        .disable(&setup.caller, 2, &proof(1))
        .await
        .expect_err("old proof");
    assert!(matches!(error, AuthError::ProofInvalid));
    setup
        .vault
        .disable(&setup.caller, 2, &proof(2))
        .await
        .expect("new proof");
}

#[tokio::test]
async fn disabling_deletes_the_vault() {
    let setup = created().await;
    setup
        .vault
        .disable(&setup.caller, 1, &proof(1))
        .await
        .expect("disabled");
    assert_eq!(
        setup
            .vault
            .status(setup.caller.user_id)
            .await
            .expect("read"),
        None
    );
    // A new vault can follow, with a new key.
    setup
        .vault
        .create(&setup.caller, new_vault())
        .await
        .expect("created again");
}

#[tokio::test]
async fn epochs_keep_rising_after_a_vault_is_disabled() {
    let setup = created().await;
    assert_eq!(setup.vault.next(&setup.caller).await.expect("next"), 2);
    let change = VaultChange::new(1, proof(1), seal(2)).remove(RECOVERY_SLOT);
    setup
        .vault
        .change(&setup.caller, change)
        .await
        .expect("changed");
    setup
        .vault
        .disable(&setup.caller, 2, &proof(1))
        .await
        .expect("disabled");
    assert_eq!(setup.vault.next(&setup.caller).await.expect("next"), 3);
    // A start epoch at or below the disabled vault's is a conflict: read `next` again.
    for epoch in [1, 2] {
        let error = setup
            .vault
            .create(&setup.caller, new_vault().epoch(epoch))
            .await
            .expect_err("not above the retired epoch");
        assert!(matches!(error, AuthError::VaultConflict), "{error:?}");
    }
    let error = setup
        .vault
        .create(&setup.caller, new_vault().epoch(0))
        .await
        .expect_err("zero");
    assert_eq!(field(&error), "epoch");
    let vault = setup
        .vault
        .create(&setup.caller, new_vault().epoch(3))
        .await
        .expect("created again");
    assert_eq!(vault.epoch, 3);
    assert_eq!(setup.vault.next(&setup.caller).await.expect("next"), 4);
    // The next disable keeps the higher epoch.
    setup
        .vault
        .disable(&setup.caller, 3, &proof(1))
        .await
        .expect("disabled");
    assert_eq!(setup.vault.next(&setup.caller).await.expect("next"), 4);
}

#[tokio::test]
async fn clients_without_a_start_epoch_still_start_at_one() {
    let setup = created().await;
    setup
        .vault
        .disable(&setup.caller, 1, &proof(1))
        .await
        .expect("disabled");
    let vault = setup
        .vault
        .create(&setup.caller, new_vault())
        .await
        .expect("created again");
    assert_eq!(vault.epoch, 1);
}

#[tokio::test]
async fn used_slots_record_the_time() {
    let setup = created().await;
    let now: DateTime<Utc> = setup.harness.fakes.clock.now();
    setup
        .vault
        .used(&setup.caller, RECOVERY_SLOT)
        .await
        .expect("used");
    let vault = setup.vault.get(&setup.caller).await.expect("stored");
    let slot = vault
        .slots
        .iter()
        .find(|slot| slot.id.to_string() == RECOVERY_SLOT)
        .expect("slot");
    assert_eq!(slot.last_used_at, Some(now));
    assert_eq!(vault.epoch, 1, "metadata only");
    let error = setup
        .vault
        .used(&setup.caller, KEY_SLOT)
        .await
        .expect_err("missing");
    assert!(matches!(error, AuthError::NotFound { entity: "Slot" }));
}

#[tokio::test]
async fn vaults_are_per_account() {
    let setup = created().await;
    let other = setup
        .harness
        .create(&setup.caller, "bob", crate::values::Role::User)
        .await;
    let signed = setup
        .harness
        .login("bob", crate::services::fixture::PASSWORD)
        .await
        .expect("bob signs in");
    let bob = setup.harness.principal(&signed).await;
    assert_eq!(bob.user_id, other.id);
    let error = setup.vault.get(&bob).await.expect_err("own vault only");
    assert!(matches!(error, AuthError::VaultMissing));
    let change = VaultChange::new(1, proof(1), seal(2)).remove(RECOVERY_SLOT);
    let error = setup
        .vault
        .change(&bob, change)
        .await
        .expect_err("not bob's");
    assert!(matches!(error, AuthError::VaultMissing));
}

#[test]
fn inputs_hide_the_proof() {
    let change = VaultChange::new(1, "secret-proof-value", seal(1));
    assert!(!format!("{change:?}").contains("secret-proof-value"));
    let rotation = Rotation::new(1, "secret-proof-value", new_vault());
    assert!(!format!("{rotation:?}").contains("secret-proof-value"));
}

#[tokio::test]
async fn callers_without_a_known_sign_in_cannot_create() {
    let setup = setup().await;
    let external = Principal::external(
        setup.caller.user_id,
        setup.caller.username.clone(),
        setup.caller.role,
        crate::values::AuthMethod::Microsoft,
    );
    let error = setup
        .vault
        .create(&external, new_vault())
        .await
        .expect_err("no sign-in time");
    assert!(matches!(error, AuthError::ReauthRequired));
}

#[tokio::test]
async fn untrimmed_labels_are_refused() {
    let setup = setup().await;
    let slot = SlotInput::new(
        RECOVERY_SLOT,
        "recovery_key",
        "rsauth/v1",
        " Paper ",
        wrap(1),
    );
    let error = setup
        .vault
        .create(
            &setup.caller,
            NewVault::new("rsauth/v1", kid(1), verifier(1), seal(1), vec![slot]),
        )
        .await
        .expect_err("untrimmed");
    assert_eq!(field(&error), "slots[0].label");
}

/// A vault of the caller with a recovery key slot and a password slot.
async fn with_password() -> Setup {
    let setup = setup().await;
    let input = NewVault::new(
        "rsauth/v1",
        kid(1),
        verifier(1),
        seal(1),
        vec![recovery(RECOVERY_SLOT, 2), password(PASSWORD_SLOT, 5)],
    );
    setup
        .vault
        .create(&setup.caller, input)
        .await
        .expect("created");
    setup
}

fn password_slot(vault: &Vault) -> &KeySlot {
    vault
        .slots
        .iter()
        .find(|slot| slot.kind == SlotKind::Password)
        .expect("a password slot")
}

#[tokio::test]
async fn password_slots_are_bound_to_the_current_password() {
    let setup = with_password().await;
    let vault = setup.vault.get(&setup.caller).await.expect("stored");
    let slot = password_slot(&vault);
    assert!(!slot.stale);
    assert_eq!(slot.salt.as_ref().map(Salt::bytes), Some(vec![5; 32]));
    let identifier = setup
        .harness
        .fakes
        .store
        .identifier(
            setup.caller.user_id,
            setup.harness.opaque.suite(),
            &[setup.harness.opaque.server_key().to_owned()],
        )
        .await
        .expect("read")
        .expect("a record");
    let digest = setup.harness.fakes.tokens.sha256(&identifier).to_vec();
    assert_eq!(slot.password_record, Some(digest));
    assert!(
        vault
            .slots
            .iter()
            .filter(|slot| slot.kind != SlotKind::Password)
            .all(|slot| !slot.stale && slot.password_record.is_none() && slot.salt.is_none())
    );
}

#[tokio::test]
async fn a_password_change_makes_the_slot_stale_until_it_is_rewrapped() {
    let setup = with_password().await;
    setup.harness.fakes.clock.advance(TimeDelta::minutes(1));
    crate::services::fixture::change(
        &setup.harness.opaque,
        &setup.caller,
        crate::services::fixture::PASSWORD,
        "a brand new password",
        &crate::services::fixture::client(),
    )
    .await
    .expect("changed");
    let vault = setup.vault.get(&setup.caller).await.expect("stored");
    assert!(
        password_slot(&vault).stale,
        "wrapped against the old password"
    );

    // A relabel keeps the old wrap, so the slot stays stale.
    let relabel = VaultChange::new(1, proof(1), seal(2)).replace(
        SlotInput::new(PASSWORD_SLOT, "password", "rsauth/v1", "Sign-in", wrap(5))
            .password(encode(&[5; 32])),
    );
    let vault = setup
        .vault
        .change(&setup.caller, relabel)
        .await
        .expect("relabeled");
    assert!(password_slot(&vault).stale, "the same wrap");
    assert_eq!(password_slot(&vault).label.as_str(), "Sign-in");

    // The client rewraps under the new export key: bound to the new password.
    let rewrap = VaultChange::new(2, proof(1), seal(3)).replace(password(PASSWORD_SLOT, 6));
    let vault = setup
        .vault
        .change(&setup.caller, rewrap)
        .await
        .expect("rewrapped");
    assert!(!password_slot(&vault).stale);
    let stored = setup.vault.get(&setup.caller).await.expect("stored");
    assert!(!password_slot(&stored).stale);
}

/// A record of another `AUTH_OPAQUE_SETUP` (or suite) is one no sign-in accepts: the slot reads
/// stale and no new password slot binds to it.
#[tokio::test]
async fn a_record_of_another_setup_counts_as_missing() {
    let setup = with_password().await;
    let store = setup.harness.fakes.store.clone();
    let (_, record) = crate::ports::OpaqueRepository::find(store.as_ref(), &setup.caller.username)
        .await
        .expect("read")
        .expect("an account");
    let record = record.expect("a record");
    let moved = crate::entities::NewRecord {
        suite: record.suite.clone(),
        server_key: "another setup".to_owned(),
        identifier: record.identifier.clone(),
        record: record.record.clone(),
        at: record.changed_at,
    };
    crate::ports::OpaqueRepository::save(store.as_ref(), setup.caller.user_id, moved)
        .await
        .expect("saved");
    let vault = setup.vault.get(&setup.caller).await.expect("stored");
    assert!(
        password_slot(&vault).stale,
        "the same identifier, another setup"
    );
    let replace = VaultChange::new(1, proof(1), seal(2)).replace(password(PASSWORD_SLOT, 6));
    let error = setup
        .vault
        .change(&setup.caller, replace)
        .await
        .expect_err("no usable record");
    assert_eq!(field(&error), "replace[0].kind");
}

/// During a rotation of the OPAQUE setup (ADR-017), a record under the previous setup still
/// signs in with the same export key, so its slot stays fresh; the rekey after that sign-in
/// makes a new record (a new export key), and the slot reads stale until the client rewraps it.
#[tokio::test]
async fn a_rekey_makes_the_slot_stale_until_it_is_rewrapped() {
    use crate::ports::OpaqueRepository;
    use crate::services::fixture::{PASSWORD, client};
    use crate::testing::FakeOpaque;

    let setup = with_password().await;
    // The record was made under a setup that is now the previous one.
    let previous = crate::testing::Fakes::setup(6);
    let store = setup.harness.fakes.store.clone();
    let (_, record) = OpaqueRepository::find(store.as_ref(), &setup.caller.username)
        .await
        .expect("read")
        .expect("an account");
    let record = record.expect("a record");
    let moved = crate::entities::NewRecord {
        suite: record.suite.clone(),
        server_key: encode(&[6; 32]),
        identifier: record.identifier.clone(),
        record: record.record.clone(),
        at: record.changed_at,
    };
    OpaqueRepository::save(store.as_ref(), setup.caller.user_id, moved)
        .await
        .expect("saved");
    let harness = Harness::on(
        setup.harness.fakes.clone(),
        AuthConfig::builder().vault(true).opaque_previous(previous),
    )
    .await;
    let vault = harness.auth.vault().expect("vault on").clone();
    let stored = vault.get(&setup.caller).await.expect("stored");
    assert!(
        !password_slot(&stored).stale,
        "the previous setup still opens it"
    );

    let step = harness
        .opaque
        .login_start("root", &FakeOpaque::request(), &client())
        .await
        .expect("answered");
    let proven = harness
        .opaque
        .login_finish(
            step.token.expose(),
            &FakeOpaque::finalization(PASSWORD),
            &client(),
        )
        .await
        .expect("signs in");
    let token = proven.rekey.clone().expect("a rekey");
    let signed = proven.session().expect("a session");
    let caller = harness.principal(&signed).await;
    let start = harness
        .opaque
        .rekey_start(&caller, token.expose(), &FakeOpaque::request())
        .await
        .expect("starts");
    harness
        .opaque
        .rekey_finish(&caller, start.token.expose(), &FakeOpaque::upload(PASSWORD))
        .await
        .expect("moved");
    let stored = vault.get(&caller).await.expect("stored");
    assert!(password_slot(&stored).stale, "a new export key");
    let rewrap = VaultChange::new(1, proof(1), seal(2)).replace(password(PASSWORD_SLOT, 6));
    let changed = vault.change(&caller, rewrap).await.expect("rewrapped");
    assert!(!password_slot(&changed).stale);
}

#[tokio::test]
async fn a_password_reset_makes_the_slot_stale() {
    let setup = setup().await;
    let member = setup
        .harness
        .create(&setup.caller, "member", crate::values::Role::User)
        .await;
    let signed = setup
        .harness
        .login("member", crate::services::fixture::PASSWORD)
        .await
        .expect("signed in");
    let principal = setup.harness.principal(&signed).await;
    let input = NewVault::new(
        "rsauth/v1",
        kid(1),
        verifier(1),
        seal(1),
        vec![recovery(RECOVERY_SLOT, 2), password(PASSWORD_SLOT, 5)],
    );
    setup
        .vault
        .create(&principal, input)
        .await
        .expect("created");

    // An administrator's reset deletes the record: the slot is stale, and no new password
    // slot can be made until the person enrolls again.
    setup.harness.fakes.clock.advance(TimeDelta::minutes(1));
    let enrollment = setup
        .harness
        .admin
        .enroll(&setup.caller, member.id)
        .await
        .expect("reset");
    let reader = Principal {
        user_id: member.id,
        ..setup.caller.clone()
    };
    let vault = setup.vault.get(&reader).await.expect("kept");
    assert!(password_slot(&vault).stale, "no record");
    let replace = VaultChange::new(1, proof(1), seal(2)).replace(password(PASSWORD_SLOT, 6));
    let error = setup
        .vault
        .change(&reader, replace)
        .await
        .expect_err("no password");
    assert_eq!(field(&error), "replace[0].kind");

    // The new password does not bring the old slot back: its export key differs.
    crate::services::fixture::enroll(
        &setup.harness.opaque,
        enrollment.token.expose(),
        "the password after a reset",
    )
    .await
    .expect("enrolled");
    let vault = setup.vault.get(&reader).await.expect("kept");
    assert!(password_slot(&vault).stale, "another record");
}

#[tokio::test]
async fn password_slots_keep_their_rules() {
    let setup = setup().await;
    let cases = [
        (
            vec![password(PASSWORD_SLOT, 5)],
            "slots",
            "a password slot alone",
        ),
        (
            vec![
                recovery(RECOVERY_SLOT, 2),
                password(PASSWORD_SLOT, 5),
                password(&slot_id(9), 6),
            ],
            "slots",
            "two password slots",
        ),
        (
            vec![
                recovery(RECOVERY_SLOT, 2),
                SlotInput::new(PASSWORD_SLOT, "password", "rsauth/v1", "", wrap(5)),
            ],
            "slots[1].salt",
            "no salt",
        ),
        (
            vec![
                recovery(RECOVERY_SLOT, 2),
                SlotInput::new(PASSWORD_SLOT, "password", "rsauth/v1", "", wrap(5))
                    .password(encode(&[5; 8])),
            ],
            "slots[1].salt",
            "a short salt",
        ),
        (
            vec![recovery(RECOVERY_SLOT, 2).password(encode(&[5; 32]))],
            "slots[0].salt",
            "a salt on another kind",
        ),
        (
            vec![
                recovery(RECOVERY_SLOT, 2),
                password(PASSWORD_SLOT, 5).kdf(KdfInput::new(
                    "argon2id",
                    65536,
                    10,
                    1,
                    encode(&[1; 16]),
                )),
            ],
            "slots[1].kdf",
            "KDF parameters on a password slot",
        ),
    ];
    for (slots, name, case) in cases {
        let error = setup
            .vault
            .create(
                &setup.caller,
                NewVault::new("rsauth/v1", kid(1), verifier(1), seal(1), slots),
            )
            .await
            .expect_err(case);
        assert_eq!(field(&error), name, "{case}");
    }

    // The last slot beside a password slot stays.
    let setup = with_password().await;
    let change = VaultChange::new(1, proof(1), seal(2)).remove(RECOVERY_SLOT);
    let error = setup
        .vault
        .change(&setup.caller, change)
        .await
        .expect_err("password alone");
    assert_eq!(field(&error), "slots");
    let change = VaultChange::new(1, proof(1), seal(2))
        .remove(RECOVERY_SLOT)
        .insert(passphrase(PASSPHRASE_SLOT, 1));
    setup
        .vault
        .change(&setup.caller, change)
        .await
        .expect("another slot replaces it");
    let change = VaultChange::new(2, proof(1), seal(3)).remove(PASSWORD_SLOT);
    let vault = setup
        .vault
        .change(&setup.caller, change)
        .await
        .expect("password slots can go");
    assert_eq!(vault.slots.len(), 1);
}

#[tokio::test]
async fn rotation_binds_the_new_password_wrap() {
    let setup = with_password().await;
    setup.harness.fakes.clock.advance(TimeDelta::minutes(1));
    crate::services::fixture::change(
        &setup.harness.opaque,
        &setup.caller,
        crate::services::fixture::PASSWORD,
        "a brand new password",
        &crate::services::fixture::client(),
    )
    .await
    .expect("changed");
    let rotation = Rotation::new(
        1,
        proof(1),
        NewVault::new(
            "rsauth/v1",
            kid(2),
            verifier(2),
            seal(2),
            vec![recovery(RECOVERY_SLOT, 3), password(PASSWORD_SLOT, 7)],
        ),
    );
    let vault = setup
        .vault
        .rotate(&setup.caller, rotation)
        .await
        .expect("rotated");
    assert!(!password_slot(&vault).stale);
}

/// Vault ports that must stay untouched: every call panics.
struct Sealed;

#[async_trait]
impl VaultRepository for Sealed {
    async fn find(&self, _: UserId) -> AuthResult<Option<Vault>> {
        panic!("the vault storage was called while the vault is off")
    }
    async fn status(&self, _: UserId) -> AuthResult<Option<VaultStatus>> {
        panic!("the vault storage was called while the vault is off")
    }
    async fn insert(&self, _: &Vault) -> AuthResult<bool> {
        panic!("the vault storage was called while the vault is off")
    }
    async fn save(&self, _: &Vault, _: i64) -> AuthResult<bool> {
        panic!("the vault storage was called while the vault is off")
    }
    async fn delete(&self, _: UserId, _: i64, _: DateTime<Utc>) -> AuthResult<bool> {
        panic!("the vault storage was called while the vault is off")
    }
    async fn retired(&self, _: UserId) -> AuthResult<i64> {
        panic!("the vault storage was called while the vault is off")
    }
    async fn touch(&self, _: UserId, _: SlotId, _: DateTime<Utc>) -> AuthResult<bool> {
        panic!("the vault storage was called while the vault is off")
    }
}

impl Digest for Sealed {
    fn sha256(&self, _: &[u8]) -> [u8; 32] {
        panic!("the vault digest was called while the vault is off")
    }
}

#[tokio::test]
async fn an_off_vault_has_no_service_and_touches_no_port() {
    let fakes = Fakes::new();
    let ports = fakes
        .ports()
        .vaults(Arc::new(Sealed))
        .digest(Arc::new(Sealed));
    let config = AuthConfig::builder()
        .opaque_setup(crate::testing::Fakes::SETUP)
        .setup_token("setup-token-for-tests")
        .build()
        .expect("valid");
    let auth = AuthService::new(ports, config).await.expect("starts");
    assert!(auth.vault().is_none());
    // Sign-in and everything shared still work.
    let password = auth.opaque().expect("password sign-in");
    let signed =
        crate::services::fixture::register(password, "root", crate::services::fixture::PASSWORD)
            .await
            .expect("registers");
    auth.verify(signed.token.expose()).await.expect("verifies");
}

#[tokio::test]
async fn an_on_vault_needs_its_ports() {
    let fakes = Fakes::new();
    let mut ports = fakes.ports();
    ports.vaults = None;
    let config = AuthConfig::builder()
        .opaque_setup(crate::testing::Fakes::SETUP)
        .setup_token("setup-token-for-tests")
        .vault(true)
        .build()
        .expect("valid");
    let error = AuthService::new(ports, config)
        .await
        .err()
        .expect("refused");
    assert_eq!(error.code(), "INTERNAL_ERROR");
}
