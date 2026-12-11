use serde_json::{Value, json};

use super::*;
use crate::{DataKey, Kid, RecoveryKey};

const RP: &str = "vault.example.com";
const ACCOUNT: &str = "0195a2b4-7c1d-7e3f-8a9b-00000000abcd";
const RECOVERY_ID: &str = "0195a2b4-7c1d-7e3f-8a9b-000000000002";
const BLUE_ID: &str = "0195a2b4-7c1d-7e3f-8a9b-000000000003";
const GREEN_ID: &str = "0195a2b4-7c1d-7e3f-8a9b-000000000004";
const OTHER_ID: &str = "0195a2b4-7c1d-7e3f-8a9b-000000000005";

fn stream(start: u8) -> impl FnMut(&mut [u8]) {
    let mut next = start;
    move |bytes: &mut [u8]| {
        for byte in bytes {
            *byte = next;
            next = next.wrapping_add(1);
        }
    }
}

fn keys() -> Keys {
    Keys::new(DataKey::new([7; 32]), Kid::new([9; 16]))
}

/// A fake authenticator's PRF: a deterministic output per credential and salt.
fn output(credential: &[u8], salt: &[u8]) -> [u8; 32] {
    Sha256::digest(frame("test/prf", &[credential, salt])).into()
}

fn credential(id: &[u8], prf: Value) -> Credential {
    serde_json::from_value(json!({
        "id": encode(id),
        "rawId": encode(id),
        "type": "public-key",
        "response": { "clientDataJSON": "e30", "authenticatorData": "AA", "signature": "AA" },
        "authenticatorAttachment": "cross-platform",
        "clientExtensionResults": { "prf": prf, "credProps": { "rk": false } },
    }))
    .expect("credential")
}

/// The assertion a fake authenticator answers for `id` on `salt`.
fn assertion(id: &[u8], salt: &[u8]) -> Credential {
    credential(
        id,
        json!({ "results": { "first": encode(&output(id, salt)) } }),
    )
}

struct Vault {
    keys: Keys,
    header: Header,
}

/// A vault with a recovery key, two security keys at [`RP`], and one at another relying party.
fn vault() -> Vault {
    let keys = keys();
    let mut random = stream(1);
    let mut key = |id: &str, credential: &[u8], salt: &[u8], rp: &str| {
        keys.security_key(
            &mut random,
            id,
            "Key",
            &Target::new(credential, salt).expect("target"),
            &output(credential, salt),
            rp,
        )
        .expect("security key slot")
    };
    let slots = vec![
        key(BLUE_ID, &[1; 48], &[11; 32], RP),
        key(GREEN_ID, &[2; 16], &[12; 32], RP),
        key(OTHER_ID, &[3; 32], &[13; 32], "example.org"),
        keys.recovery(
            &mut stream(90),
            RECOVERY_ID,
            "Recovery key",
            &RecoveryKey::new([5; 32]),
        )
        .expect("recovery slot"),
    ];
    let header = keys.create(slots, 1).expect("created").header();
    Vault { keys, header }
}

fn salt_for(options: &Value, id: &[u8]) -> Option<String> {
    options["extensions"]["prf"]["evalByCredential"][encode(id)]["first"]
        .as_str()
        .map(str::to_owned)
}

#[test]
fn creation_options_ask_for_prf_with_the_slot_salt() {
    let vault = vault();
    let salt = [21; 32];
    let options = Setup::new(RP, "Example", ACCOUNT, "alice")
        .exclude(&vault.header.slots)
        .options(&mut stream(3), &salt)
        .expect("options");
    let json = serde_json::to_value(&options).expect("json");
    assert_eq!(json["rp"], json!({ "id": RP, "name": "Example" }));
    assert_eq!(json["user"]["id"], encode(&user_handle(ACCOUNT)));
    assert_eq!(json["user"]["name"], "alice");
    assert_eq!(json["user"]["displayName"], "alice");
    let algorithms: Vec<i64> = options.pub_key_cred_params.iter().map(|p| p.alg).collect();
    assert_eq!(algorithms, [-7, -8, -257]);
    assert!(json["pubKeyCredParams"][0]["type"] == "public-key");
    assert_eq!(
        json["authenticatorSelection"],
        json!({ "residentKey": "preferred", "requireResidentKey": false, "userVerification": "required" })
    );
    assert_eq!(json["attestation"], "none");
    assert!(json.get("hints").is_none());
    assert_eq!(
        json["extensions"],
        json!({ "credProps": true, "prf": { "eval": { "first": encode(&salt) } } })
    );
    // Only the keys at this relying party are excluded, by their base64url ids.
    let excluded: Vec<&str> = options
        .exclude_credentials
        .iter()
        .map(|descriptor| descriptor.id.as_str())
        .collect();
    assert_eq!(excluded, [encode(&[1; 48]), encode(&[2; 16])]);
    let challenge = decode(&options.challenge, "challenge").expect("base64url");
    assert_eq!(challenge.len(), 32);
    assert!(!options.challenge.contains('='));
}

#[test]
fn attachments_pick_the_authenticator() {
    let setup = Setup::new(RP, "Example", ACCOUNT, "alice").display("Alice");
    let key = setup
        .clone()
        .attachment(Attachment::SecurityKey)
        .options(&mut stream(3), &[1; 32])
        .expect("options");
    assert_eq!(key.user.display_name, "Alice");
    assert_eq!(key.authenticator_selection.resident_key, "discouraged");
    assert_eq!(
        key.authenticator_selection
            .authenticator_attachment
            .as_deref(),
        Some("cross-platform")
    );
    assert_eq!(key.hints, ["security-key"]);
    let platform = setup
        .attachment(Attachment::Platform)
        .options(&mut stream(3), &[1; 32])
        .expect("options");
    assert_eq!(platform.authenticator_selection.resident_key, "preferred");
    assert_eq!(platform.hints, ["client-device"]);
}

#[test]
fn creation_options_refuse_bad_inputs() {
    let setup = Setup::new(RP, "Example", ACCOUNT, "alice");
    for salt in [&[1u8; 15][..], &[1; 65]] {
        assert!(setup.options(&mut stream(3), salt).is_err());
    }
    for rp in [
        "https://vault.example.com",
        "intranet",
        "Vault.example.com",
        "192.0.2.1",
    ] {
        let mut bad = setup.clone();
        bad.rp_id = rp.to_owned();
        assert!(bad.options(&mut stream(3), &[1; 32]).is_err(), "{rp}");
    }
    let nameless = Setup::new(RP, "Example", ACCOUNT, " ");
    assert!(nameless.options(&mut stream(3), &[1; 32]).is_err());
}

#[test]
fn user_handles_are_derived_and_stable() {
    let handle = user_handle(ACCOUNT);
    assert_eq!(
        handle,
        user_handle(&format!(" {} ", ACCOUNT.to_uppercase()))
    );
    assert_ne!(handle, user_handle("0195a2b4-7c1d-7e3f-8a9b-00000000abce"));
    // Never the second factor's handle (the account id's bytes) or the id's text.
    assert_ne!(&handle[..], ACCOUNT.as_bytes());
    assert!(!handle.starts_with(&[0x01, 0x95, 0xa2, 0xb4]));
}

#[test]
fn request_options_map_each_credential_to_its_salt() {
    let vault = vault();
    let targets = Target::slots(RP, &vault.header.slots).expect("targets");
    assert_eq!(targets.len(), 2, "the slot at example.org is left out");
    let options = request_options(&mut stream(4), RP, &targets).expect("options");
    let json = serde_json::to_value(&options).expect("json");
    assert_eq!(json["rpId"], RP);
    assert_eq!(json["userVerification"], "required");
    let allowed: Vec<&str> = json["allowCredentials"]
        .as_array()
        .expect("list")
        .iter()
        .map(|descriptor| {
            assert_eq!(descriptor["type"], "public-key");
            descriptor["id"].as_str().expect("id")
        })
        .collect();
    assert_eq!(allowed, [encode(&[1; 48]), encode(&[2; 16])]);
    assert_eq!(salt_for(&json, &[1; 48]), Some(encode(&[11; 32])));
    assert_eq!(salt_for(&json, &[2; 16]), Some(encode(&[12; 32])));
    assert_eq!(salt_for(&json, &[3; 32]), None);
    for text in allowed {
        assert!(!text.contains('=') && !text.contains('+') && !text.contains('/'));
    }
    assert_eq!(
        request_options(&mut stream(4), "example.net", &[]),
        Err(VaultError::MissingSlot)
    );
    assert_eq!(
        Target::slots("example.net", &vault.header.slots).map(|found| found.len()),
        Ok(0)
    );
}

/// A security key slot without its relying party id, which no client makes and no server takes.
fn unbound(keys: &Keys, id: &str) -> Slot {
    let target = Target::new(&[1; 48], &[11; 32]).expect("target");
    let mut slot = keys
        .security_key(&mut stream(1), id, "Old key", &target, &[0; 32], RP)
        .expect("slot");
    slot.rp_id = None;
    slot
}

#[test]
fn new_slots_need_a_relying_party() {
    let keys = keys();
    let target = Target::new(&[1; 48], &[11; 32]).expect("target");
    for rp in [
        "",
        "Example.com",
        "intranet",
        "192.0.2.1",
        "https://example.com",
    ] {
        assert!(
            keys.security_key(&mut stream(1), BLUE_ID, "Key", &target, &[0; 32], rp)
                .is_err(),
            "{rp:?}"
        );
    }
    let slot = keys
        .security_key(&mut stream(1), BLUE_ID, "Key", &target, &[0; 32], RP)
        .expect("slot");
    assert_eq!(slot.rp_id.as_deref(), Some(RP));
    keys.confirm(&slot, &Secret::SecurityKey(&[0; 32]))
        .expect("opens");
}

#[test]
fn slots_serve_only_their_relying_party() {
    let keys = keys();
    let target = Target::new(&[1; 48], &[11; 32]).expect("target");
    let bound = keys
        .security_key(&mut stream(1), BLUE_ID, "Key", &target, &[0; 32], RP)
        .expect("slot");
    assert!(bound.serves(RP) && !bound.serves("example.org"));
    let unbound = unbound(&keys, BLUE_ID);
    assert!(!unbound.serves(RP) && !unbound.serves("example.org"));
    assert!(keys.create(vec![unbound], 1).is_err(), "rpId is required");
    let recovery = keys
        .recovery(&mut stream(1), RECOVERY_ID, "", &RecoveryKey::new([5; 32]))
        .expect("slot");
    assert!(!recovery.serves(RP));
}

#[test]
fn a_new_credential_without_prf_is_refused() {
    let id = [8u8; 20];
    let missing: Credential = serde_json::from_value(json!({
        "id": encode(&id), "rawId": encode(&id), "type": "public-key",
        "clientExtensionResults": { "credProps": { "rk": true } },
    }))
    .expect("credential");
    assert_eq!(missing.created(), Err(VaultError::NoPrf));
    let bare: Credential = serde_json::from_value(json!({
        "id": encode(&id), "rawId": encode(&id), "type": "public-key",
    }))
    .expect("credential");
    assert_eq!(bare.created(), Err(VaultError::NoPrf));
    assert_eq!(
        credential(&id, json!({ "enabled": false })).created(),
        Err(VaultError::NoPrf)
    );
    assert_eq!(credential(&id, json!({})).created(), Err(VaultError::NoPrf));
    // Enabled without a result: evaluate with an assertion before making the slot.
    let later = credential(&id, json!({ "enabled": true }))
        .created()
        .expect("enabled");
    assert_eq!(later.credential_id, id);
    assert_eq!(later.output, None);
    assert_eq!(later.discoverable, Some(false));
    let now = credential(
        &id,
        json!({ "enabled": true, "results": { "first": encode(&[4; 32]) } }),
    )
    .created()
    .expect("evaluated");
    assert_eq!(now.output.expect("output").bytes(), &[4; 32]);
}

#[test]
fn prf_outputs_must_have_32_bytes() {
    let id = [8u8; 20];
    for length in [0, 16, 31, 33, 64] {
        let wrong = json!({ "enabled": true, "results": { "first": encode(&vec![4; length]) } });
        assert!(
            matches!(
                credential(&id, wrong.clone()).created(),
                Err(VaultError::Invalid(_))
            ),
            "{length}"
        );
        assert!(matches!(
            credential(&id, wrong).asserted(),
            Err(VaultError::Invalid(_))
        ));
    }
    let padded = json!({ "results": { "first": format!("{}=", encode(&[4; 32])) } });
    assert!(credential(&id, padded).asserted().is_err());
    assert_eq!(
        credential(&id, json!({ "enabled": true })).asserted(),
        Err(VaultError::NoPrf)
    );
    // The slot refuses other lengths too.
    let keys = keys();
    let target = Target::new(&[1; 8], &[2; 32]).expect("target");
    for length in [31, 33, 64] {
        assert!(
            keys.security_key(&mut stream(1), BLUE_ID, "", &target, &vec![3; length], RP)
                .is_err(),
            "{length}"
        );
    }
}

#[test]
fn credentials_must_be_well_formed() {
    let mismatched: Credential = serde_json::from_value(json!({
        "id": encode(&[1; 16]), "rawId": encode(&[2; 16]), "type": "public-key",
        "clientExtensionResults": { "prf": { "results": { "first": encode(&[4; 32]) } } },
    }))
    .expect("credential");
    assert!(matches!(mismatched.asserted(), Err(VaultError::Invalid(_))));
    let typed: Credential = serde_json::from_value(json!({
        "id": encode(&[1; 16]), "rawId": encode(&[1; 16]), "type": "password",
        "clientExtensionResults": { "prf": { "results": { "first": encode(&[4; 32]) } } },
    }))
    .expect("credential");
    assert!(matches!(typed.asserted(), Err(VaultError::Invalid(_))));
    // Nothing secret reaches Debug.
    let asserted = assertion(&[1; 16], &[2; 32]);
    let secret = encode(&output(&[1; 16], &[2; 32]));
    assert!(!format!("{asserted:?}").contains(&secret));
    let read = asserted.asserted().expect("asserted");
    assert!(!format!("{read:?}").contains(&secret));
    assert!(format!("{:?}", read.output).contains(".."));
}

#[test]
fn an_assertion_unlocks_its_own_slot() {
    let vault = vault();
    let (opened, slot) =
        open(&vault.header, &assertion(&[2; 16], &[12; 32]), Some(1)).expect("unlocked");
    assert_eq!(opened.key(), vault.keys.key());
    assert_eq!(slot, GREEN_ID);
    let (_, slot) = open(&vault.header, &assertion(&[1; 48], &[11; 32]), None).expect("unlocked");
    assert_eq!(slot, BLUE_ID);
    // The output on another salt, or another authenticator's output, opens nothing.
    assert_eq!(
        open(&vault.header, &assertion(&[2; 16], &[11; 32]), None).map(|_| ()),
        Err(VaultError::WrongSecret)
    );
    assert_eq!(
        open(&vault.header, &assertion(&[9; 16], &[12; 32]), None).map(|_| ()),
        Err(VaultError::MissingSlot)
    );
    assert_eq!(
        open(&vault.header, &assertion(&[2; 16], &[12; 32]), Some(2)).map(|_| ()),
        Err(VaultError::Rollback)
    );
}

/// The whole client flow: creation options, a credential that gave no PRF result at creation,
/// an evaluation assertion, the slot, the change, and an unlock with a fresh assertion before
/// the change is sent (the "unwrap before save" rule).
#[test]
fn a_new_key_becomes_a_slot() {
    let vault = vault();
    let salt = crate::new_prf_salt(&mut stream(30));
    let id = [6u8; 32];
    let _options = Setup::new(RP, "Example", ACCOUNT, "alice")
        .options(&mut stream(3), &salt)
        .expect("options");
    let created = credential(&id, json!({ "enabled": true }))
        .created()
        .expect("created");
    assert!(created.output.is_none());
    let target = Target::new(&created.credential_id, &salt).expect("target");
    let evaluation = request_options(&mut stream(5), RP, &[target]).expect("options");
    let evaluation = serde_json::to_value(&evaluation).expect("json");
    assert_eq!(salt_for(&evaluation, &id), Some(encode(&salt)));
    let asserted = assertion(&id, &salt).asserted().expect("asserted");
    let slot = vault
        .keys
        .security_key(
            &mut stream(40),
            "0195a2b4-7c1d-7e3f-8a9b-000000000006",
            "Spare key",
            &Target::new(&asserted.credential_id, &salt).expect("target"),
            asserted.output.bytes(),
            RP,
        )
        .expect("slot");
    let fresh = assertion(&id, &salt).asserted().expect("fresh");
    vault
        .keys
        .confirm(&slot, &fresh.output.secret())
        .expect("unwraps before save");
    let changed = assertion(&id, &[99; 32]).asserted().expect("other output");
    assert_eq!(
        vault.keys.confirm(&slot, &changed.output.secret()),
        Err(VaultError::WrongSecret)
    );
    let (_, next) = vault
        .keys
        .change(&vault.header, Some(1))
        .insert(slot)
        .finish()
        .expect("change");
    let (opened, slot) = open(&next, &assertion(&id, &salt), Some(2)).expect("unwraps");
    assert_eq!(opened.key(), vault.keys.key());
    assert_eq!(slot, "0195a2b4-7c1d-7e3f-8a9b-000000000006");
}

#[test]
fn the_seal_covers_the_relying_party() {
    let vault = vault();
    vault.keys.check(&vault.header).expect("sealed");
    let position = vault
        .header
        .slots
        .iter()
        .position(|slot| slot.id == BLUE_ID)
        .expect("slot");
    let mut swapped = vault.header.clone();
    swapped.slots[position].rp_id = Some("example.org".to_owned());
    assert_eq!(vault.keys.check(&swapped), Err(VaultError::Seal));
    let mut dropped = vault.header.clone();
    dropped.slots[position].rp_id = None;
    assert_eq!(vault.keys.check(&dropped), Err(VaultError::Seal));
    // A relying party id moved into the password salt field is refused, though the bytes are the
    // same: the parts are framed under their own labels, and the kind refuses a salt.
    let mut moved = vault.header.clone();
    let slot = &mut moved.slots[position];
    slot.salt = Some(encode(RP.as_bytes()));
    slot.rp_id = None;
    assert_ne!(
        slot.sealed_fields().expect("frames"),
        vault.header.slots[position]
            .sealed_fields()
            .expect("frames"),
        "another frame"
    );
    assert_eq!(vault.keys.check(&moved), Err(VaultError::Seal));
    let output = output(&[1; 48], &[11; 32]);
    assert_eq!(
        crate::unlock(&moved, BLUE_ID, &Secret::SecurityKey(&output), Some(1), &[]).map(|_| ()),
        Err(VaultError::Seal)
    );
    assert!(!moved.slots[position].serves(RP));
    assert!(!moved.slots[position].serves("example.org"));
    let keys = keys();
    // The JSON field is rpId, and the server rules hold on every set.
    let json = serde_json::to_value(&vault.header).expect("json");
    assert!(
        json["slots"]
            .as_array()
            .expect("slots")
            .iter()
            .any(|slot| slot["rpId"] == RP)
    );
    let mut wrong = vault.header.slots.clone();
    wrong[0].rp_id = Some("Not a domain".to_owned());
    assert!(keys.create(wrong, 1).is_err());
    let mut recovery = keys
        .recovery(&mut stream(1), RECOVERY_ID, "", &RecoveryKey::new([5; 32]))
        .expect("slot");
    recovery.rp_id = Some(RP.to_owned());
    assert!(keys.create(vec![recovery], 1).is_err());
}

#[test]
fn second_factor_options_gain_prf_inputs() {
    let vault = vault();
    let mut options = json!({
        "challenge": "c2VydmVy",
        "timeout": 300000,
        "rpId": RP,
        "allowCredentials": [
            { "type": "public-key", "id": encode(&[1; 48]), "transports": ["usb"] },
            { "type": "public-key", "id": encode(&[7; 16]) },
        ],
        "userVerification": "preferred",
    });
    let count = extend_request(&mut options, &vault.header.slots).expect("extended");
    assert_eq!(count, 1);
    assert_eq!(options["userVerification"], "required");
    assert_eq!(
        options["challenge"], "c2VydmVy",
        "the server's challenge stays"
    );
    assert_eq!(salt_for(&options, &[1; 48]), Some(encode(&[11; 32])));
    assert_eq!(salt_for(&options, &[7; 16]), None);
    assert_eq!(options["allowCredentials"][0]["transports"][0], "usb");

    // No vault credential among them: unchanged.
    let mut other = json!({
        "challenge": "c2VydmVy", "rpId": "example.org", "userVerification": "preferred",
        "allowCredentials": [{ "type": "public-key", "id": encode(&[1; 48]) }],
    });
    let before = other.clone();
    assert_eq!(extend_request(&mut other, &vault.header.slots), Ok(0));
    assert_eq!(other, before);
    assert!(extend_request(&mut json!({ "allowCredentials": [] }), &[]).is_err());

    let mut creation = json!({
        "rp": { "id": RP, "name": "Example" },
        "authenticatorSelection": { "residentKey": "preferred", "userVerification": "preferred" },
        "extensions": { "credProps": true },
    });
    extend_creation(&mut creation, &[21; 32]).expect("extended");
    assert_eq!(
        creation["authenticatorSelection"]["userVerification"],
        "required"
    );
    assert_eq!(
        creation["authenticatorSelection"]["residentKey"],
        "preferred"
    );
    assert_eq!(creation["extensions"]["credProps"], true);
    assert_eq!(
        creation["extensions"]["prf"]["eval"]["first"],
        encode(&[21; 32])
    );
    assert!(extend_creation(&mut creation, &[1; 8]).is_err());
}

#[test]
fn the_prf_result_is_stripped_before_the_server() {
    let id = [1u8; 16];
    let mut json = json!({
        "id": encode(&id), "rawId": encode(&id), "type": "public-key",
        "clientExtensionResults": {
            "prf": { "results": { "first": encode(&[4; 32]) } },
            "credProps": { "rk": true },
        },
    });
    assert!(strip(&mut json));
    assert!(json["clientExtensionResults"].get("prf").is_none());
    assert_eq!(json["clientExtensionResults"]["credProps"]["rk"], true);
    assert!(!strip(&mut json));
    assert!(!strip(&mut json!({ "id": "x" })));
}

#[test]
fn server_prf_inputs_never_survive() {
    let vault = vault();
    // A hostile server asks a key that holds no slot for these options to evaluate a real slot's
    // salt, hoping the client posts the output back with the assertion.
    let hostile = json!({
        "eval": { "first": encode(&[11; 32]) },
        "evalByCredential": { encode(&[1; 48]): { "first": encode(&[11; 32]) } },
    });
    let mut none = json!({
        "challenge": "c2VydmVy", "rpId": "example.org", "userVerification": "preferred",
        "allowCredentials": [{ "type": "public-key", "id": encode(&[1; 48]) }],
        "extensions": { "prf": hostile.clone(), "credProps": true },
    });
    assert_eq!(extend_request(&mut none, &vault.header.slots), Ok(0));
    assert!(none["extensions"].get("prf").is_none(), "{none}");
    assert_eq!(
        none["extensions"]["credProps"], true,
        "other extensions stay"
    );
    assert_eq!(none["userVerification"], "preferred");

    let mut some = json!({
        "challenge": "c2VydmVy", "rpId": RP,
        "allowCredentials": [
            { "type": "public-key", "id": encode(&[1; 48]) },
            { "type": "public-key", "id": encode(&[7; 16]) },
        ],
        "extensions": { "prf": {
            "eval": { "first": encode(&[12; 32]) },
            "evalByCredential": { encode(&[7; 16]): { "first": encode(&[12; 32]) } },
        } },
    });
    assert_eq!(extend_request(&mut some, &vault.header.slots), Ok(1));
    assert_eq!(
        some["extensions"]["prf"],
        json!({ "evalByCredential": { encode(&[1; 48]): { "first": encode(&[11; 32]) } } })
    );
    let mut broken = json!({ "rpId": RP, "allowCredentials": [], "extensions": [] });
    assert!(extend_request(&mut broken, &vault.header.slots).is_err());

    let mut creation = json!({
        "rp": { "id": RP, "name": "Example" },
        "extensions": { "credProps": true, "prf": hostile },
    });
    extend_creation(&mut creation, &[21; 32]).expect("extended");
    assert_eq!(
        creation["extensions"]["prf"],
        json!({ "eval": { "first": encode(&[21; 32]) } })
    );
    assert_eq!(creation["extensions"]["credProps"], true);
}

#[test]
fn split_strips_the_body_by_construction() {
    let vault = vault();
    let id = [1u8; 48];
    let json = json!({
        "id": encode(&id), "rawId": encode(&id), "type": "public-key",
        "response": { "clientDataJSON": "e30", "authenticatorData": "AA", "signature": "AA" },
        "clientExtensionResults": {
            "prf": { "results": { "first": encode(&output(&id, &[11; 32])) } },
            "credProps": { "rk": false },
        },
    });
    let (body, credential) = split(json).expect("split");
    assert!(body["clientExtensionResults"].get("prf").is_none());
    assert_eq!(body["clientExtensionResults"]["credProps"]["rk"], false);
    assert_eq!(
        body["response"]["signature"], "AA",
        "the rest goes to the server"
    );
    let (opened, slot) = open(&vault.header, &credential, Some(1)).expect("unlocks");
    assert_eq!(opened.key(), vault.keys.key());
    assert_eq!(slot, BLUE_ID);
    assert!(!format!("{credential:?}").contains(&encode(&output(&id, &[11; 32]))));
    // Without a PRF result the body still goes, and the client learns there is no output.
    let (_, bare) =
        split(json!({ "id": "AQID", "rawId": "AQID", "type": "public-key" })).expect("split");
    assert_eq!(bare.asserted().map(|_| ()), Err(VaultError::NoPrf));
    assert!(split(json!({ "id": "AQID" })).is_err());
}

#[test]
fn damaged_or_foreign_slots_are_skipped() {
    let vault = vault();
    let mut slots = vault.header.slots.clone();
    let blue = slots
        .iter()
        .position(|slot| slot.id == BLUE_ID)
        .expect("blue");
    let green = slots
        .iter()
        .position(|slot| slot.id == GREEN_ID)
        .expect("green");
    slots[blue].credential_id = Some("not base64url!".to_owned());
    let found = Target::slots(RP, &slots).expect("the others still unlock");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].credential_id, [2; 16]);
    slots[green].scheme = "example/legacy".to_owned();
    assert!(
        !slots[green].serves(RP),
        "another scheme has its own handler"
    );
    assert_eq!(Target::slots(RP, &slots).map(|found| found.len()), Ok(0));
    assert_eq!(
        request_options(
            &mut stream(1),
            RP,
            &Target::slots(RP, &slots).expect("slots")
        ),
        Err(VaultError::MissingSlot)
    );
}
