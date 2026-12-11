use serde_json::{Value, json};

use crate::encoding::{decode, encode};
use crate::kdf::{KdfParams, MIN_MEMORY};
use crate::key::{NONCE_BYTES, TAG_BYTES};
use crate::keys::record_aad;
use crate::slot::SCHEME;
use crate::{
    DataKey, Header, Keys, Kid, RECORD_ALGORITHM, RecoveryKey, Secret, Slot, SlotKind,
    VAULT_SCHEME, VaultError, new_id, unlock,
};

/// A deterministic byte stream: 0, 1, 2, ... from `start`.
fn stream(start: u8) -> impl FnMut(&mut [u8]) {
    let mut next = start;
    move |bytes: &mut [u8]| {
        for byte in bytes {
            *byte = next;
            next = next.wrapping_add(1);
        }
    }
}

const PASSPHRASE: &str = "correct horse battery staple";
const PASSPHRASE_ID: &str = "0195a2b4-7c1d-7e3f-8a9b-000000000001";
const RECOVERY_ID: &str = "0195a2b4-7c1d-7e3f-8a9b-000000000002";
const KEY_ID: &str = "0195a2b4-7c1d-7e3f-8a9b-000000000003";

fn keys() -> Keys {
    Keys::new(DataKey::new([7; 32]), Kid::new([9; 16]))
}

/// The cheapest parameters the bounds allow, so tests stay fast.
fn cheap() -> KdfParams {
    KdfParams {
        alg: "argon2id".to_owned(),
        m: MIN_MEMORY,
        t: 1,
        p: 1,
        salt: encode(&[3; 16]),
    }
}

fn passphrase_slot(keys: &Keys, random: &mut dyn crate::Random) -> Slot {
    Slot {
        id: PASSPHRASE_ID.to_owned(),
        kind: SlotKind::Passphrase,
        scheme: SCHEME.to_owned(),
        label: " Passphrase ".to_owned(),
        wrap: String::new(),
        kdf: Some(cheap()),
        prf_salt: None,
        credential_id: None,
        rp_id: None,
        salt: None,
        stale: false,
    }
    .seal(
        random,
        keys.key(),
        keys.kid(),
        &Secret::Passphrase(PASSPHRASE),
    )
    .expect("sealed")
}

struct Vault {
    keys: Keys,
    recovery: RecoveryKey,
    header: Header,
}

fn vault() -> Vault {
    let mut random = stream(1);
    let keys = keys();
    let recovery = RecoveryKey::new([5; 32]);
    let slots = vec![
        keys.recovery(&mut random, RECOVERY_ID, "Recovery key", &recovery)
            .expect("recovery slot"),
        passphrase_slot(&keys, &mut random),
    ];
    let header = keys.create(slots, 1).expect("request").header();
    Vault {
        keys,
        recovery,
        header,
    }
}

#[test]
fn every_slot_unlocks_and_checks_the_seal() {
    let vault = vault();
    assert_eq!(vault.header.slots[0].id, PASSPHRASE_ID, "sorted by id");
    assert_eq!(
        vault.header.slots[0].label, "Passphrase",
        "trimmed like the server"
    );
    let opened = unlock(
        &vault.header,
        PASSPHRASE_ID,
        &Secret::Passphrase(PASSPHRASE),
        None,
    )
    .expect("passphrase");
    assert_eq!(opened.key(), vault.keys.key());
    let opened = unlock(
        &vault.header,
        RECOVERY_ID,
        &Secret::RecoveryKey(&vault.recovery),
        None,
    )
    .expect("recovery key");
    assert_eq!(opened.kid(), vault.keys.kid());
}

#[test]
fn a_composed_passphrase_unlocks_like_a_decomposed_one() {
    let mut random = stream(1);
    let keys = keys();
    let slot = Slot {
        id: PASSPHRASE_ID.to_owned(),
        kind: SlotKind::Passphrase,
        scheme: SCHEME.to_owned(),
        label: String::new(),
        wrap: String::new(),
        kdf: Some(cheap()),
        prf_salt: None,
        credential_id: None,
        rp_id: None,
        salt: None,
        stale: false,
    }
    .seal(
        &mut random,
        keys.key(),
        keys.kid(),
        &Secret::Passphrase("caf\u{e9} au lait!"),
    )
    .expect("sealed");
    let opened = slot
        .open(keys.kid(), &Secret::Passphrase("cafe\u{301} au lait!"))
        .expect("NFC");
    assert_eq!(opened, *keys.key());
}

#[test]
fn wrong_secrets_fail() {
    let vault = vault();
    let error = unlock(
        &vault.header,
        PASSPHRASE_ID,
        &Secret::Passphrase("not the passphrase"),
        None,
    )
    .expect_err("wrong");
    assert_eq!(error, VaultError::WrongSecret);
    let other = RecoveryKey::new([6; 32]);
    let error = unlock(
        &vault.header,
        RECOVERY_ID,
        &Secret::RecoveryKey(&other),
        None,
    )
    .expect_err("wrong");
    assert_eq!(error, VaultError::WrongSecret);
    let error = unlock(
        &vault.header,
        RECOVERY_ID,
        &Secret::Passphrase(PASSPHRASE),
        None,
    )
    .expect_err("kind");
    assert_eq!(error, VaultError::WrongSecret);
    let error =
        unlock(&vault.header, KEY_ID, &Secret::Passphrase(PASSPHRASE), None).expect_err("missing");
    assert_eq!(error, VaultError::MissingSlot);
}

#[test]
fn a_wrap_moved_to_another_slot_or_key_fails() {
    let vault = vault();
    let mut moved = vault.header.slots[1].clone();
    moved.id = KEY_ID.to_owned();
    assert_eq!(
        moved
            .open(vault.keys.kid(), &Secret::RecoveryKey(&vault.recovery))
            .expect_err("moved"),
        VaultError::WrongSecret
    );
    let other = Kid::new([1; 16]);
    assert_eq!(
        vault.header.slots[1]
            .open(&other, &Secret::RecoveryKey(&vault.recovery))
            .expect_err("other key id"),
        VaultError::WrongSecret
    );
    // Weaker parameters than the slot was made with do not open it either.
    let mut weaker = vault.header.slots[0].clone();
    if let Some(kdf) = weaker.kdf.as_mut() {
        kdf.salt = encode(&[4; 16]);
    }
    assert_eq!(
        weaker
            .open(vault.keys.kid(), &Secret::Passphrase(PASSPHRASE))
            .expect_err("changed parameters"),
        VaultError::WrongSecret
    );
}

#[test]
fn the_seal_catches_a_changed_header() {
    let vault = vault();
    vault.keys.check(&vault.header).expect("genuine");
    let mut changes: Vec<(&str, Header)> = Vec::new();
    let mut dropped = vault.header.clone();
    dropped.slots.remove(1);
    changes.push(("dropped slot", dropped));
    let mut relabeled = vault.header.clone();
    relabeled.slots[0].label = "Old".to_owned();
    changes.push(("relabeled", relabeled));
    let mut rolled = vault.header.clone();
    rolled.epoch = 2;
    changes.push(("other epoch", rolled));
    let mut swapped = vault.header.clone();
    swapped.slots[1]
        .wrap
        .clone_from(&vault.header.slots[0].wrap);
    changes.push(("swapped wrap", swapped));
    let mut downgraded = vault.header.clone();
    downgraded.slots[0].scheme = "my-app/keyring/v1".to_owned();
    changes.push(("other scheme", downgraded));
    let mut verifier = vault.header.clone();
    verifier.verifier = encode(&[0; 32]);
    changes.push(("other verifier", verifier));
    let mut kid = vault.header.clone();
    kid.kid = encode(&[1; 16]);
    changes.push(("other key id", kid));
    let mut added = vault.header.clone();
    let mut extra = vault.header.slots[1].clone();
    extra.id = KEY_ID.to_owned();
    added.slots.push(extra);
    changes.push(("added slot", added));
    for (name, header) in changes {
        assert_eq!(vault.keys.check(&header), Err(VaultError::Seal), "{name}");
    }
    // A header the server changed never unlocks.
    let mut relabeled = vault.header.clone();
    relabeled.slots[1].label = "Mine".to_owned();
    let error = unlock(
        &relabeled,
        RECOVERY_ID,
        &Secret::RecoveryKey(&vault.recovery),
        None,
    )
    .expect_err("changed");
    assert_eq!(error, VaultError::Seal);
}

#[test]
fn an_older_header_is_a_rollback() {
    let vault = vault();
    vault.keys.current(&vault.header, 1).expect("current");
    assert_eq!(
        vault.keys.current(&vault.header, 2),
        Err(VaultError::Rollback)
    );
}

#[test]
fn the_verifier_is_the_hash_of_the_proof() {
    use sha2::{Digest, Sha256};
    let keys = keys();
    let proof = decode(&keys.proof(), "proof").expect("proof");
    assert_eq!(proof.len(), 32);
    assert_eq!(keys.verifier(), encode(&Sha256::digest(&proof)));
    let other = Keys::new(DataKey::new([7; 32]), Kid::new([8; 16]));
    assert_ne!(
        other.proof(),
        keys.proof(),
        "the key id is part of the proof"
    );
}

#[test]
fn changes_seal_the_next_epoch() {
    let vault = vault();
    let mut random = stream(50);
    let key = vault
        .keys
        .security_key(
            &mut random,
            KEY_ID,
            "Blue key",
            &crate::prf::Target::new(&[1; 64], &[2; 32]).expect("target"),
            &[3; 32],
            "vault.example.com",
        )
        .expect("security key slot");
    let (change, next) = vault
        .keys
        .change(&vault.header, None)
        .remove(RECOVERY_ID)
        .insert(key)
        .finish()
        .expect("change");
    assert_eq!(change.epoch, 1);
    assert_eq!(change.proof, vault.keys.proof());
    assert_eq!(next.epoch, 2);
    vault
        .keys
        .check(&next)
        .expect("the server's next header checks");
    let opened = unlock(&next, KEY_ID, &Secret::SecurityKey(&[3; 32]), None).expect("key");
    assert_eq!(opened.key(), vault.keys.key());
    let error = unlock(&next, KEY_ID, &Secret::SecurityKey(&[4; 32]), None).expect_err("other");
    assert_eq!(error, VaultError::WrongSecret);
    let error = vault
        .keys
        .change(&next, None)
        .remove(PASSPHRASE_ID)
        .remove(KEY_ID)
        .finish()
        .expect_err("last slot");
    assert!(matches!(error, VaultError::Invalid(_)));
    // The server's other rules, so a client never sends a change the server refuses.
    let again = next.slots[1].clone();
    for (name, changes) in [
        ("empty", vault.keys.change(&next, None)),
        (
            "same id twice",
            vault
                .keys
                .change(&next, None)
                .remove(KEY_ID)
                .insert(again.clone()),
        ),
        ("second passphrase", {
            let mut second = next.slots[0].clone();
            second.id = RECOVERY_ID.to_owned();
            vault.keys.change(&next, None).insert(second)
        }),
        ("same credential", {
            let mut copy = again.clone();
            copy.id = RECOVERY_ID.to_owned();
            vault.keys.change(&next, None).insert(copy)
        }),
        ("other kind", {
            let mut changed = again.clone();
            changed.kind = SlotKind::RecoveryKey;
            vault.keys.change(&next, None).replace(changed)
        }),
    ] {
        assert!(changes.finish().is_err(), "{name}");
    }
    // A change of a header the server altered is refused before anything is signed.
    let mut altered = next.clone();
    altered.slots.remove(0);
    let error = vault
        .keys
        .change(&altered, None)
        .remove(KEY_ID)
        .finish()
        .expect_err("altered");
    assert_eq!(error, VaultError::Seal);
    // Relabels are trimmed before sealing, as the server stores them.
    let mut relabeled = next.slots[1].clone();
    relabeled.label = "  Red key  ".to_owned();
    let (_, after) = vault
        .keys
        .change(&next, None)
        .replace(relabeled)
        .finish()
        .expect("relabel");
    assert_eq!(after.slots[1].label, "Red key");
    vault
        .keys
        .check(&after)
        .expect("seal over the trimmed label");
    let body = serde_json::to_value(&change).expect("json");
    assert_eq!(body["remove"], json!([RECOVERY_ID]));
    assert_eq!(body["add"][0]["kind"], "security_key");
    assert!(body["add"][0]["prfSalt"].is_string());
}

#[test]
fn rotation_moves_to_a_new_key() {
    let vault = vault();
    let mut random = stream(90);
    let fresh = Keys::generate(&mut random);
    let slot = fresh
        .recovery(&mut random, RECOVERY_ID, "", &vault.recovery)
        .expect("slot");
    let rotation = fresh
        .rotate(&vault.keys, &vault.header, vec![slot.clone()], Some(1))
        .expect("rotation");
    assert_eq!(
        rotation.proof,
        vault.keys.proof(),
        "proven with the old key"
    );
    let header = Header {
        scheme: rotation.scheme.clone(),
        kid: rotation.kid.clone(),
        epoch: 2,
        verifier: rotation.verifier.clone(),
        seal: rotation.seal.clone(),
        slots: rotation.slots.clone(),
    };
    let opened = unlock(
        &header,
        RECOVERY_ID,
        &Secret::RecoveryKey(&vault.recovery),
        None,
    )
    .expect("new");
    assert_eq!(opened.key(), fresh.key());
    assert!(
        vault
            .keys
            .rotate(&vault.keys, &vault.header, vec![slot], None)
            .is_err(),
        "same key id"
    );
}

#[test]
fn other_schemes_do_not_open() {
    let mut random = stream(7);
    let keys = keys();
    let recovery = RecoveryKey::new([5; 32]);
    let aad = crate::frame::frame(
        "my-app/wrap/recovery/v1",
        &[keys.kid().to_string().as_bytes()],
    );
    let (nonce, sealed) = DataKey::new(*recovery.bytes())
        .seal(&mut random, keys.key().bytes(), &aad)
        .expect("sealed");
    let slot = Slot {
        id: RECOVERY_ID.to_owned(),
        kind: SlotKind::RecoveryKey,
        scheme: "my-app/keyring/v1".to_owned(),
        label: String::new(),
        wrap: format!("{}.{}", encode(&nonce), encode(&sealed)),
        kdf: None,
        prf_salt: None,
        credential_id: None,
        rp_id: None,
        salt: None,
        stale: false,
    };
    let header = keys.create(vec![slot], 1).expect("request").header();
    let error = unlock(&header, RECOVERY_ID, &Secret::RecoveryKey(&recovery), None)
        .expect_err("other scheme");
    assert_eq!(
        error,
        VaultError::UnknownScheme("my-app/keyring/v1".to_owned())
    );
}

#[test]
fn recovery_keys_read_back_leniently() {
    let key = RecoveryKey::generate(&mut stream(11));
    let text = key.format();
    assert_eq!(text.split('-').count(), 11);
    assert_eq!(RecoveryKey::parse(&text).expect("as written"), key);
    let sloppy = text
        .to_lowercase()
        .replace('-', " ")
        .replace('1', "l")
        .replace('0', "o");
    assert_eq!(RecoveryKey::parse(&sloppy).expect("lenient"), key);
    let mut typo: Vec<char> = text.chars().collect();
    typo[3] = if typo[3] == 'A' { 'B' } else { 'A' };
    let typo: String = typo.into_iter().collect();
    assert_eq!(RecoveryKey::parse(&typo), Err(VaultError::RecoveryTypo));
    assert_eq!(RecoveryKey::parse("ABCDE"), Err(VaultError::RecoveryTypo));
    assert_eq!(format!("{key:?}"), "RecoveryKey(..)");
}

#[test]
fn passphrases_and_parameters_are_bounded() {
    let mut random = stream(1);
    let keys = keys();
    let error = keys
        .passphrase(&mut random, PASSPHRASE_ID, "", "short")
        .expect_err("weak");
    assert_eq!(error, VaultError::WeakPassphrase(12));
    let mut huge = cheap();
    huge.m = 1 << 30;
    assert!(huge.derive(PASSPHRASE).is_err(), "too much memory");
    let mut slow = cheap();
    slow.t = 1000;
    assert!(slow.check().is_err());
    let mut other = cheap();
    other.alg = "scrypt".to_owned();
    assert!(other.check().is_err());
    let defaults = KdfParams::generate(&mut random);
    assert_eq!((defaults.m, defaults.t, defaults.p), (65536, 10, 1));
}

#[test]
fn slot_ids_and_labels_follow_the_server_rules() {
    let id = new_id(&mut stream(0));
    assert_eq!(id, "00010203-0405-4607-8809-0a0b0c0d0e0f");
    let keys = keys();
    let recovery = RecoveryKey::new([5; 32]);
    assert!(
        keys.recovery(&mut stream(1), "NOT-A-UUID", "", &recovery)
            .is_err()
    );
    assert!(
        keys.recovery(&mut stream(1), RECOVERY_ID, &"x".repeat(65), &recovery)
            .is_err()
    );
}

#[test]
fn records_are_bound_to_the_key_kind_and_id() {
    let keys = keys();
    let mut random = stream(4);
    let sealed = keys
        .seal_record(&mut random, "my-app/record/v1", "widgets", "42", b"{}")
        .expect("sealed");
    let plain = keys
        .open_record("my-app/record/v1", "widgets", "42", &sealed)
        .expect("opens");
    assert_eq!(plain.as_slice(), b"{}");
    for (kind, id) in [("widgets", "43"), ("gadgets", "42"), ("widgets4", "2")] {
        assert_eq!(
            keys.open_record("my-app/record/v1", kind, id, &sealed),
            Err(VaultError::Damaged)
        );
    }
    let other = Keys::new(DataKey::new([7; 32]), Kid::new([8; 16]));
    assert_eq!(
        other.open_record("my-app/record/v1", "widgets", "42", &sealed),
        Err(VaultError::Damaged)
    );
}

#[test]
fn application_data_is_bound_to_its_label_and_fields() {
    let keys = keys();
    let mut random = stream(3);
    let sealed = keys
        .encrypt(&mut random, "my-app/record/v1", &[b"widgets", b"42"], b"{}")
        .expect("sealed");
    let plain = keys
        .decrypt("my-app/record/v1", &[b"widgets", b"42"], &sealed)
        .expect("opens");
    assert_eq!(plain.as_slice(), b"{}");
    for (label, fields) in [
        (
            "my-app/record/v1",
            [b"widgets".as_slice(), b"43".as_slice()],
        ),
        ("my-app/other/v1", [b"widgets".as_slice(), b"42".as_slice()]),
    ] {
        assert_eq!(
            keys.decrypt(label, &fields, &sealed),
            Err(VaultError::Damaged)
        );
    }
}

/// Sealed data starts with its algorithm id, then the nonce: another id is refused before any
/// decryption, and a value too short for a nonce and a tag is damaged.
#[test]
fn records_carry_their_algorithm_id() {
    let keys = keys();
    let fields: [&[u8]; 2] = [b"widgets", b"42"];
    let sealed = keys
        .encrypt(&mut stream(5), "my-app/record/v1", &fields, b"{}")
        .expect("sealed");
    assert_eq!(sealed[0], RECORD_ALGORITHM);
    assert_eq!(sealed.len(), 1 + NONCE_BYTES + 2 + TAG_BYTES);
    for algorithm in [0, 2, 255] {
        let mut other = sealed.clone();
        other[0] = algorithm;
        assert_eq!(
            keys.decrypt("my-app/record/v1", &fields, &other),
            Err(VaultError::UnknownAlgorithm(algorithm))
        );
    }
    for length in [0, 1, 1 + NONCE_BYTES, 1 + NONCE_BYTES + TAG_BYTES - 1] {
        assert_eq!(
            keys.decrypt("my-app/record/v1", &fields, &sealed[..length]),
            Err(VaultError::Damaged),
            "{length} bytes"
        );
    }
}

/// The algorithm id is part of the associated data: a value sealed as if another algorithm id
/// stood in front (one that passes the id check, simulated by sealing with that id in the
/// associated data) does not open.
#[test]
fn records_bind_their_algorithm_id() {
    let keys = keys();
    let fields: [&[u8]; 2] = [b"widgets", b"42"];
    let label = "my-app/record/v1";
    let aad = record_aad(RECORD_ALGORITHM + 1, label, &fields);
    let (nonce, ciphertext) = keys.key.seal(&mut stream(5), b"{}", &aad).expect("sealed");
    let mut sealed = vec![RECORD_ALGORITHM];
    sealed.extend_from_slice(&nonce);
    sealed.extend_from_slice(&ciphertext);
    assert_eq!(
        keys.decrypt(label, &fields, &sealed),
        Err(VaultError::Damaged)
    );
    let aad = record_aad(RECORD_ALGORITHM, label, &fields);
    let (nonce, ciphertext) = keys.key.seal(&mut stream(5), b"{}", &aad).expect("sealed");
    let mut sealed = vec![RECORD_ALGORITHM];
    sealed.extend_from_slice(&nonce);
    sealed.extend_from_slice(&ciphertext);
    assert!(keys.decrypt(label, &fields, &sealed).is_ok());
}

/// A header of a scheme this library does not know is refused, by `unlock` before any slot is
/// opened and by `check`.
#[test]
fn headers_of_unknown_schemes_are_refused() {
    let vault = vault();
    let mut header = vault.header.clone();
    assert_eq!(header.scheme, VAULT_SCHEME);
    header.scheme = "rsauth/v2".to_owned();
    let expected = Err(VaultError::UnknownVaultScheme("rsauth/v2".to_owned()));
    assert_eq!(vault.keys.check(&header), expected);
    assert_eq!(
        unlock(
            &header,
            RECOVERY_ID,
            &Secret::RecoveryKey(&vault.recovery),
            None
        )
        .map(|_| ()),
        expected
    );
}

#[test]
fn keys_export_and_import() {
    let keys = keys();
    let text = keys.export();
    let back = Keys::import(&text).expect("import");
    assert_eq!(back.key(), keys.key());
    assert_eq!(back.kid(), keys.kid());
    assert!(!format!("{keys:?}").contains(&encode(keys.key().bytes())));
    assert!(Keys::import("nope").is_err());
}

#[test]
fn headers_read_the_server_response() {
    let vault = vault();
    let mut body = serde_json::to_value(&vault.header).expect("json");
    body["createdAt"] = json!("2026-12-06T00:00:00Z");
    body["slots"][0]["lastUsedAt"] = json!("2026-12-06T00:00:00Z");
    let header: Header = serde_json::from_value(body).expect("response");
    vault.keys.check(&header).expect("same header");
}

/// The test vectors: fixed inputs and every format they produce. Other implementations (the
/// TypeScript package, applications) check against `vectors.json`. Run with
/// `RSAUTH_VAULT_VECTORS=write` to write the file after a deliberate format change.
#[test]
fn matches_the_test_vectors() {
    let vault = vault();
    let mut random = stream(200);
    let sealed = vault
        .keys
        .encrypt(
            &mut random,
            "my-app/record/v1",
            &[b"widgets", b"42"],
            b"{\"name\":\"a\"}",
        )
        .expect("sealed");
    let actual = json!({
        "comment": "rsauth-vault test vectors (ADR-007). Random bytes come from a counter stream; the passphrase slot uses m=19456, t=1, p=1.",
        "dataKey": encode(vault.keys.key().bytes()),
        "kid": vault.keys.kid().to_string(),
        "passphrase": PASSPHRASE,
        "recoveryKey": vault.recovery.format(),
        "proof": vault.keys.proof(),
        "verifier": vault.keys.verifier(),
        "header": serde_json::to_value(&vault.header).expect("json"),
        "envelope": {
            "label": "my-app/record/v1",
            "fields": ["widgets", "42"],
            "plaintext": "{\"name\":\"a\"}",
            "sealed": encode(&sealed),
        },
    });
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/vectors.json");
    if std::env::var("RSAUTH_VAULT_VECTORS").as_deref() == Ok("write") {
        let text = serde_json::to_string_pretty(&actual).expect("json") + "\n";
        std::fs::write(path, text).expect("written");
    }
    let expected: Value =
        serde_json::from_str(&std::fs::read_to_string(path).expect("vectors.json")).expect("json");
    assert_eq!(actual, expected);
    // The vectors open as documented.
    let header: Header = serde_json::from_value(expected["header"].clone()).expect("header");
    let recovery =
        RecoveryKey::parse(expected["recoveryKey"].as_str().expect("text")).expect("key");
    let opened = unlock(&header, RECOVERY_ID, &Secret::RecoveryKey(&recovery), None).expect("open");
    assert_eq!(encode(opened.key().bytes()), expected["dataKey"]);
}

/// Every leaf of the header as the server sends it (key id, epoch, verifier, seal, and each
/// slot's fields), changed one at a time: the header no longer passes the seal, or does not
/// even read. Nothing the server stores can be changed unnoticed.
#[test]
fn the_seal_catches_a_change_to_any_field() {
    fn leaves(value: &Value, path: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
        match value {
            Value::Object(map) => {
                for (key, item) in map {
                    path.push(key.clone());
                    leaves(item, path, out);
                    path.pop();
                }
            }
            Value::Array(items) => {
                for (index, item) in items.iter().enumerate() {
                    path.push(index.to_string());
                    leaves(item, path, out);
                    path.pop();
                }
            }
            _ => out.push(path.clone()),
        }
    }
    fn changed(value: &Value) -> Vec<Value> {
        match value {
            Value::String(text) => {
                let mut flipped: Vec<char> = text.chars().collect();
                let mut variants = vec![json!(format!("{text}A")), json!(format!(" {text}"))];
                if let Some(first) = flipped.first_mut() {
                    *first = if *first == 'A' { 'B' } else { 'A' };
                    variants.push(json!(flipped.into_iter().collect::<String>()));
                }
                variants
            }
            Value::Number(number) => {
                let number = number.as_i64().expect("integer");
                vec![json!(number + 1), json!(number - 1)]
            }
            Value::Bool(flag) => vec![json!(!flag)],
            Value::Null => vec![json!("x")],
            _ => Vec::new(),
        }
    }
    let vault = vault();
    let original = serde_json::to_value(&vault.header).expect("json");
    let mut paths = Vec::new();
    leaves(&original, &mut Vec::new(), &mut paths);
    assert!(paths.len() > 12, "{paths:?}");
    let mut checked = 0;
    for path in paths {
        let pointer = format!("/{}", path.join("/"));
        for variant in changed(original.pointer(&pointer).expect("leaf")) {
            let mut edited = original.clone();
            *edited.pointer_mut(&pointer).expect("leaf") = variant.clone();
            let Ok(header) = serde_json::from_value::<Header>(edited) else {
                continue;
            };
            if header == vault.header {
                // A spelling the client reads the same way (for example padding).
                continue;
            }
            checked += 1;
            assert!(
                vault.keys.check(&header).is_err(),
                "{pointer} = {variant} passed the seal"
            );
        }
    }
    assert!(checked > 20, "only {checked} edits read as headers");
}

/// Every single-character typo of a recovery key, at every position, with every symbol: none
/// reads as another key. The 2-byte checksum lets about 1 in 65,536 random strings through, so
/// this pins that no single typo of this key is one of them; most come back `RecoveryTypo`.
#[test]
fn single_typos_never_read_as_another_key() {
    let key = RecoveryKey::generate(&mut stream(11));
    let text = key.format();
    let symbols = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let mut typos = 0;
    for (position, original) in text.char_indices() {
        if original == '-' {
            continue;
        }
        for symbol in symbols.chars().filter(|symbol| *symbol != original) {
            let mut typo = text.clone();
            typo.replace_range(position..position + 1, &symbol.to_string());
            match RecoveryKey::parse(&typo) {
                Ok(read) => assert_eq!(read, key, "{typo} read as another key"),
                Err(error) => {
                    assert_eq!(error, VaultError::RecoveryTypo);
                    typos += 1;
                }
            }
        }
    }
    assert!(typos > 1500, "{typos}");
}

/// Every operation that reads a header takes the highest epoch the caller stored: unlocking,
/// changing, rotating, and disabling a header older than it fails with `Rollback`, and `None`
/// is the written choice to skip the check.
#[test]
fn every_operation_refuses_a_rolled_back_header() {
    let vault = vault();
    let secret = Secret::RecoveryKey(&vault.recovery);
    assert_eq!(
        unlock(&vault.header, RECOVERY_ID, &secret, Some(2)).err(),
        Some(VaultError::Rollback)
    );
    unlock(&vault.header, RECOVERY_ID, &secret, Some(1)).expect("current");
    unlock(&vault.header, RECOVERY_ID, &secret, None).expect("first read");
    let changed = vault
        .keys
        .change(&vault.header, Some(2))
        .remove(RECOVERY_ID)
        .finish();
    assert_eq!(changed.err(), Some(VaultError::Rollback));
    assert_eq!(
        vault.keys.disable(&vault.header, Some(2)).err(),
        Some(VaultError::Rollback)
    );
    vault.keys.disable(&vault.header, Some(1)).expect("current");
    let mut random = stream(70);
    let fresh = Keys::generate(&mut random);
    let slot = fresh
        .recovery(&mut random, RECOVERY_ID, "", &vault.recovery)
        .expect("slot");
    assert_eq!(
        fresh
            .rotate(&vault.keys, &vault.header, vec![slot], Some(5))
            .err(),
        Some(VaultError::Rollback)
    );
}

/// Mangled header JSON from a hostile server: parsing, the seal check, and opening a recovery
/// slot never panic, and only the untouched header checks.
#[test]
fn mangled_headers_never_panic() {
    let vault = vault();
    let text = serde_json::to_vec(&vault.header).expect("json");
    let mut state: u64 = 0x2545_f491_4f6c_dd1d;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let alphabet = b"{}[]\",:0123456789-eE.ntrufals\\ abcAZ_";
    let mut parsed = 0;
    for _ in 0..3000 {
        let mut bytes = text.clone();
        for _ in 0..(next() % 4 + 1) {
            let at = (next() as usize) % bytes.len();
            match next() % 3 {
                0 => bytes[at] = alphabet[(next() as usize) % alphabet.len()],
                1 => {
                    bytes.remove(at);
                }
                _ => bytes.insert(at, alphabet[(next() as usize) % alphabet.len()]),
            }
        }
        let Ok(header) = serde_json::from_slice::<Header>(&bytes) else {
            continue;
        };
        parsed += 1;
        let checked = vault.keys.check(&header);
        if header != vault.header {
            assert!(checked.is_err(), "a changed header checked: {header:?}");
        }
        let _ = unlock(
            &header,
            RECOVERY_ID,
            &Secret::RecoveryKey(&vault.recovery),
            Some(1),
        );
    }
    assert!(parsed > 0, "some mutations still parse");
}

const PASSWORD_ID: &str = "0195a2b4-7c1d-7e3f-8a9b-000000000004";
/// The export keys of two registrations of the account's password.
const OLD_EXPORT: [u8; 64] = [0x11; 64];
const NEW_EXPORT: [u8; 64] = [0x12; 64];

/// A vault with a recovery key slot and a password slot from [`OLD_EXPORT`].
fn with_password() -> Vault {
    let mut random = stream(1);
    let keys = keys();
    let recovery = RecoveryKey::new([5; 32]);
    let slots = vec![
        keys.recovery(&mut random, RECOVERY_ID, "Recovery key", &recovery)
            .expect("recovery slot"),
        keys.password(&mut random, PASSWORD_ID, "Password", &OLD_EXPORT)
            .expect("password slot"),
    ];
    let header = keys.create(slots, 1).expect("request").header();
    Vault {
        keys,
        recovery,
        header,
    }
}

#[test]
fn the_password_key_is_hkdf_of_the_export_key() {
    // HKDF-SHA256(0x11 * 64, salt 0x22 * 32, info "rsauth/vault/kek/password/v1"), computed
    // independently of this crate.
    let kek = crate::password::kek(&[0x11; 64], &[0x22; 32]).expect("derived");
    let expected = "eca35004c001f77291e79a02643f2cef6e5168aa4d4c07903222d53dcaddcb63";
    let hex: String = kek.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(hex, expected);
    assert_ne!(
        *crate::password::kek(&[0x11; 64], &[0x23; 32]).expect("derived"),
        *kek,
        "another salt"
    );
    assert!(
        crate::password::kek(&[0x11; 32], &[0x22; 32]).is_err(),
        "short key"
    );
    assert!(
        crate::password::kek(&[0x11; 64], &[0x22; 8]).is_err(),
        "short salt"
    );
}

#[test]
fn password_slots_open_with_their_export_key() {
    let vault = with_password();
    let slot = vault.header.password().expect("a password slot");
    assert_eq!(slot.id, PASSWORD_ID);
    assert_eq!(
        decode(slot.salt.as_deref().expect("salt"), "salt")
            .expect("b64")
            .len(),
        32
    );
    let opened = unlock(
        &vault.header,
        PASSWORD_ID,
        &Secret::Password(&OLD_EXPORT),
        Some(1),
    )
    .expect("opens");
    assert_eq!(opened.key(), vault.keys.key());
    vault
        .keys
        .confirm(slot, &Secret::Password(&OLD_EXPORT))
        .expect("confirmed");
    // Another kind's secret is the wrong secret, not a stale password.
    assert_eq!(
        unlock(
            &vault.header,
            PASSWORD_ID,
            &Secret::RecoveryKey(&vault.recovery),
            None,
        )
        .err(),
        Some(VaultError::WrongSecret)
    );
    assert!(matches!(
        unlock(
            &vault.header,
            PASSWORD_ID,
            &Secret::Password(&[1; 32]),
            None,
        ),
        Err(VaultError::Invalid(_))
    ));
}

#[test]
fn a_new_password_leaves_the_slot_stale_until_it_is_rewrapped() {
    let vault = with_password();
    assert_eq!(
        unlock(
            &vault.header,
            PASSWORD_ID,
            &Secret::Password(&NEW_EXPORT),
            None,
        )
        .err(),
        Some(VaultError::StalePassword)
    );
    // Right after the change, the client (still holding the keys) rewraps the same slot.
    let mut random = stream(60);
    let slot = vault.header.password().expect("a password slot");
    let rewrapped = vault
        .keys
        .password(&mut random, &slot.id, &slot.label, &NEW_EXPORT)
        .expect("rewrapped");
    assert_ne!(rewrapped.salt, slot.salt, "a fresh salt");
    let (change, header) = vault
        .keys
        .change(&vault.header, Some(1))
        .replace(rewrapped)
        .finish()
        .expect("change");
    assert_eq!(change.replace.len(), 1);
    let opened = unlock(
        &header,
        PASSWORD_ID,
        &Secret::Password(&NEW_EXPORT),
        Some(2),
    )
    .expect("the new password opens it");
    assert_eq!(opened.key(), vault.keys.key());
    assert_eq!(
        unlock(&header, PASSWORD_ID, &Secret::Password(&OLD_EXPORT), None,).err(),
        Some(VaultError::StalePassword)
    );
}

#[test]
fn the_seal_and_the_wrap_cover_the_password_salt() {
    let vault = with_password();
    let mut header = vault.header.clone();
    let slot = header
        .slots
        .iter_mut()
        .find(|slot| slot.kind == SlotKind::Password)
        .expect("a password slot");
    slot.salt = Some(encode(&[0x33; 32]));
    assert_eq!(vault.keys.check(&header), Err(VaultError::Seal));
    assert_eq!(
        unlock(&header, PASSWORD_ID, &Secret::Password(&OLD_EXPORT), None,).err(),
        Some(VaultError::StalePassword),
        "another salt gives another key"
    );
    // The server's stale hint is read but neither sealed nor sent back.
    let mut body = serde_json::to_value(&vault.header).expect("json");
    assert!(body["slots"][1].get("stale").is_none());
    body["slots"][1]["stale"] = json!(true);
    let read: Header = serde_json::from_value(body).expect("response");
    assert!(read.password().expect("slot").stale);
    vault.keys.check(&read).expect("still sealed");
}

#[test]
fn password_slots_follow_the_server_rules() {
    let vault = with_password();
    let mut random = stream(80);
    let keys = &vault.keys;
    let alone = keys
        .password(&mut random, PASSWORD_ID, "", &OLD_EXPORT)
        .expect("slot");
    assert!(matches!(
        keys.create(vec![alone.clone()], 1),
        Err(VaultError::Invalid(_))
    ));
    let id = new_id(&mut random);
    let second = keys
        .password(&mut random, &id, "", &NEW_EXPORT)
        .expect("slot");
    let recovery = keys
        .recovery(&mut random, RECOVERY_ID, "", &vault.recovery)
        .expect("slot");
    assert!(matches!(
        keys.create(vec![recovery.clone(), alone.clone(), second], 1),
        Err(VaultError::Invalid(_))
    ));
    let mut salted = recovery.clone();
    salted.salt = Some(encode(&[1; 32]));
    assert!(matches!(
        keys.create(vec![salted, alone.clone()], 1),
        Err(VaultError::Invalid(_))
    ));
    let mut unsalted = alone.clone();
    unsalted.salt = None;
    assert!(matches!(
        keys.create(vec![recovery, unsalted], 1),
        Err(VaultError::Invalid(_))
    ));
    // Removing the last other slot would leave the password slot alone.
    assert!(matches!(
        keys.change(&vault.header, Some(1))
            .remove(RECOVERY_ID)
            .finish(),
        Err(VaultError::Invalid(_))
    ));
}

#[test]
fn headers_with_fields_of_another_kind_are_refused() {
    let vault = with_password();
    vault.keys.check(&vault.header).expect("sealed");
    for (position, slot) in vault.header.slots.iter().enumerate() {
        let mut header = vault.header.clone();
        if slot.kind == SlotKind::Password {
            header.slots[position].salt = None;
        } else {
            header.slots[position].salt = Some(encode(&[1; 32]));
        }
        assert_eq!(
            vault.keys.check(&header),
            Err(VaultError::Seal),
            "salt on {}",
            slot.kind.as_str()
        );
        let mut header = vault.header.clone();
        header.slots[position].rp_id = Some("example.com".to_owned());
        assert_eq!(
            vault.keys.check(&header),
            Err(VaultError::Seal),
            "rpId on {}",
            slot.kind.as_str()
        );
    }
}
