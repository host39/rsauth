//! Value objects of the end-to-end encryption vault (ADR-007). The server checks their shape and
//! size only: wraps, seals, and salts are opaque to it. Binary values are base64url without
//! padding ([`crate::values::base64`]), decoded strictly so each has one text form.

use std::fmt;

use uuid::Uuid;

use crate::error::{AuthError, AuthResult};
use crate::values::base64;

/// Size of a key id in bytes.
pub const KID_BYTES: usize = 16;
/// Size of a proof and of a verifier in bytes (SHA-256).
pub const PROOF_BYTES: usize = 32;
/// Size of a wrap's nonce in bytes (XChaCha20-Poly1305).
pub const NONCE_BYTES: usize = 24;
/// Shortest and longest ciphertext of a wrap in bytes (a tag alone is 16).
pub const WRAP_BYTES: std::ops::RangeInclusive<usize> = 16..=256;
/// Shortest and longest salt (Argon2id salt, PRF salt, or the HKDF salt of a password slot) in
/// bytes.
pub const SALT_BYTES: std::ops::RangeInclusive<usize> = 16..=64;
/// Shortest and longest seal in bytes.
pub const SEAL_BYTES: std::ops::RangeInclusive<usize> = 16..=64;
/// Longest WebAuthn credential id in bytes (the WebAuthn limit).
pub const CREDENTIAL_BYTES: usize = 1023;
/// Longest scheme name in characters.
pub const SCHEME_CHARS: usize = 64;
/// Longest slot label in characters.
pub const LABEL_CHARS: usize = 64;

/// The one key derivation function of passphrase slots.
pub const ARGON2ID: &str = "argon2id";
/// Least Argon2id memory accepted, in KiB (19 MiB, OWASP's minimum).
pub const MIN_MEMORY: u32 = 19 * 1024;
/// Most Argon2id memory accepted, in KiB (128 MiB), so a client (a phone) is never told to
/// exhaust its memory.
pub const MAX_MEMORY: u32 = 128 * 1024;
/// Memory at which a single pass is enough for a new `rsauth/v1` slot, in KiB (46 MiB); below
/// it a new slot needs at least two passes, OWASP's weakest Argon2id settings. Stored slots
/// keep opening with the wider bounds.
pub const STRONG_MEMORY: u32 = 46 * 1024;
/// Most Argon2id passes accepted.
pub const MAX_PASSES: u32 = 16;
/// Most Argon2id lanes accepted.
pub const MAX_LANES: u32 = 4;

/// Decodes `text` as base64url of a length in `range`; `Validation` on `field` otherwise.
fn bytes(text: &str, field: &str, range: std::ops::RangeInclusive<usize>) -> AuthResult<Vec<u8>> {
    let decoded = base64::decode(text)
        .ok_or_else(|| AuthError::validation(field, "Must be base64url without padding."))?;
    if range.contains(&decoded.len()) {
        Ok(decoded)
    } else if range.start() == range.end() {
        Err(AuthError::validation(
            field,
            format!("Must be {} bytes.", range.start()),
        ))
    } else {
        Err(AuthError::validation(
            field,
            format!("Must be {} to {} bytes.", range.start(), range.end()),
        ))
    }
}

macro_rules! opaque {
    ($(#[$meta:meta])* $name:ident, $range:expr) => {
        $(#[$meta])*
        #[derive(Clone, Debug, Eq, Hash, PartialEq)]
        pub struct $name(String);

        impl $name {
            /// Checks `text`; `Validation` on `field` when it is not canonical base64url of an
            /// allowed length.
            pub fn parse(text: &str, field: &str) -> AuthResult<Self> {
                bytes(text, field, $range).map(|_| Self(text.to_owned()))
            }

            /// The base64url text.
            pub fn as_str(&self) -> &str {
                &self.0
            }

            /// The decoded bytes.
            pub fn bytes(&self) -> Vec<u8> {
                base64::decode(&self.0).unwrap_or_default()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(&self.0)
            }
        }
    };
}

opaque! {
    /// The key id of a vault's data key: 16 random bytes made by the client.
    Kid, KID_BYTES..=KID_BYTES
}

opaque! {
    /// `SHA-256(proof)`, stored with the vault; the server compares the hash of each proof with
    /// it.
    Verifier, PROOF_BYTES..=PROOF_BYTES
}

opaque! {
    /// The client's MAC over the vault header and its slots, made with the data key. Stored and
    /// returned unchanged; only clients can check it.
    Seal, SEAL_BYTES
}

opaque! {
    /// The input a security key's PRF is evaluated on.
    PrfSalt, SALT_BYTES
}

opaque! {
    /// A WebAuthn credential id.
    CredentialId, 1..=CREDENTIAL_BYTES
}

opaque! {
    /// An Argon2id salt, or the HKDF salt of a password slot.
    Salt, SALT_BYTES
}

/// The proof of key possession a client sends with every change after creation: 32 bytes
/// derived from the data key. Redacted in `Debug`.
#[derive(Clone, Eq, PartialEq)]
pub struct Proof(Vec<u8>);

impl Proof {
    pub fn parse(text: &str, field: &str) -> AuthResult<Self> {
        bytes(text, field, PROOF_BYTES..=PROOF_BYTES).map(Self)
    }

    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Proof {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Proof(..)")
    }
}

/// The data key wrapped under a slot's key, `nonce.ciphertext`: a 24-byte nonce and 16 to 256
/// bytes of ciphertext, both base64url.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Wrap(String);

impl Wrap {
    pub fn parse(text: &str, field: &str) -> AuthResult<Self> {
        let (nonce, ciphertext) = text
            .split_once('.')
            .ok_or_else(|| AuthError::validation(field, "Must be nonce.ciphertext."))?;
        bytes(nonce, field, NONCE_BYTES..=NONCE_BYTES)?;
        bytes(ciphertext, field, WRAP_BYTES)?;
        Ok(Self(text.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A slot's way to unlock the vault. More kinds may come.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[non_exhaustive]
pub enum SlotKind {
    /// An encryption passphrase through Argon2id; at most one.
    Passphrase,
    /// A random recovery key shown once; at most ten.
    RecoveryKey,
    /// The PRF output of a security key or passkey; at most ten, one per credential.
    SecurityKey,
    /// The export key of the account's OPAQUE password (ADR-016); at most one, never the only
    /// slot, and only while password sign-in is enabled.
    Password,
}

impl SlotKind {
    pub const ALL: [Self; 4] = [
        Self::Passphrase,
        Self::RecoveryKey,
        Self::SecurityKey,
        Self::Password,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passphrase => "passphrase",
            Self::RecoveryKey => "recovery_key",
            Self::SecurityKey => "security_key",
            Self::Password => "password",
        }
    }

    pub fn parse(text: &str, field: &str) -> AuthResult<Self> {
        Self::ALL
            .into_iter()
            .find(|kind| kind.as_str() == text)
            .ok_or_else(|| {
                AuthError::validation(
                    field,
                    "Must be passphrase, recovery_key, security_key, or password.",
                )
            })
    }

    /// The most slots of this kind one vault may hold.
    pub fn max(self) -> usize {
        match self {
            Self::Passphrase | Self::Password => 1,
            Self::RecoveryKey | Self::SecurityKey => 10,
        }
    }
}

impl fmt::Display for SlotKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// A slot's id, chosen by the client (so it can seal the header before sending it): a UUID in
/// its lowercase hyphenated form, never the nil UUID.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SlotId(Uuid);

impl SlotId {
    pub fn parse(text: &str, field: &str) -> AuthResult<Self> {
        match Uuid::try_parse(text) {
            Ok(id) if !id.is_nil() && id.hyphenated().to_string() == text => Ok(Self(id)),
            _ => Err(AuthError::validation(
                field,
                "Must be a UUID in lowercase hyphenated form.",
            )),
        }
    }

    pub fn as_uuid(&self) -> Uuid {
        self.0
    }
}

impl From<Uuid> for SlotId {
    fn from(value: Uuid) -> Self {
        Self(value)
    }
}

impl fmt::Display for SlotId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.hyphenated().fmt(formatter)
    }
}

/// The scheme of a vault header (ADR-007, ADR-018): how the client derives the key id, the
/// verifier, and the seal from the data key. Stored with every vault (`auth.vaults.scheme`), so
/// a second scheme can run beside the first; the server refuses schemes it does not know. More
/// schemes may come.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum VaultScheme {
    /// `rsauth/v1`: the scheme of the RsAuth client library (`seal/v1`, `proof/v1`).
    RsAuthV1,
}

impl VaultScheme {
    pub const ALL: [Self; 1] = [Self::RsAuthV1];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::RsAuthV1 => "rsauth/v1",
        }
    }

    pub fn parse(text: &str, field: &str) -> AuthResult<Self> {
        Self::ALL
            .into_iter()
            .find(|scheme| scheme.as_str() == text)
            .ok_or_else(|| AuthError::validation(field, "Must be rsauth/v1."))
    }
}

/// The format of a wrap: `rsauth/v1`, or a name an application registered for wraps it made
/// earlier. 1 to 64 characters of `a-z`, `0-9`, `.`, `_`, `/`, `-`.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Scheme(String);

impl Scheme {
    /// The scheme of the RsAuth client library.
    pub const RSAUTH_V1: &'static str = "rsauth/v1";

    pub fn parse(text: &str, field: &str) -> AuthResult<Self> {
        let allowed = |symbol: char| {
            symbol.is_ascii_lowercase() || symbol.is_ascii_digit() || "._/-".contains(symbol)
        };
        if text.is_empty() || text.len() > SCHEME_CHARS || !text.chars().all(allowed) {
            return Err(AuthError::validation(
                field,
                format!("Must be 1 to {SCHEME_CHARS} characters of a-z, 0-9, ., _, / and -."),
            ));
        }
        Ok(Self(text.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// What the user calls a slot ("Blue security key"): at most 64 characters, no control
/// characters, no leading or trailing whitespace (the seal covers it, so the server never changes
/// it). May be empty.
#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
pub struct Label(String);

impl Label {
    pub fn parse(text: &str, field: &str) -> AuthResult<Self> {
        if text.trim() != text {
            return Err(AuthError::validation(
                field,
                "Must not start or end with whitespace.",
            ));
        }
        if text.chars().count() > LABEL_CHARS {
            return Err(AuthError::validation(
                field,
                format!("Must be at most {LABEL_CHARS} characters."),
            ));
        }
        if text.chars().any(char::is_control) {
            return Err(AuthError::validation(
                field,
                "Must not contain control characters.",
            ));
        }
        Ok(Self(text.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The Argon2id parameters of a passphrase slot. The server refuses values outside the bounds,
/// so it never stores parameters that would make a client hang or run out of memory.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KdfParams {
    /// Always [`ARGON2ID`].
    pub alg: String,
    /// Memory in KiB.
    pub memory: u32,
    pub passes: u32,
    pub lanes: u32,
    pub salt: Salt,
}

impl KdfParams {
    /// At least OWASP's weakest Argon2id settings: two passes, or one pass with
    /// [`STRONG_MEMORY`]. New `rsauth/v1` slots must be strong.
    pub fn strong(&self) -> bool {
        self.passes >= 2 || self.memory >= STRONG_MEMORY
    }

    /// Checks every parameter; `field` prefixes the name of the failing one (`field.m`).
    pub fn parse(
        alg: &str,
        memory: u32,
        passes: u32,
        lanes: u32,
        salt: &str,
        field: &str,
    ) -> AuthResult<Self> {
        if alg != ARGON2ID {
            return Err(AuthError::validation(
                format!("{field}.alg"),
                format!("Must be {ARGON2ID}."),
            ));
        }
        if !(MIN_MEMORY..=MAX_MEMORY).contains(&memory) {
            return Err(AuthError::validation(
                format!("{field}.m"),
                format!("Must be {MIN_MEMORY} to {MAX_MEMORY} KiB."),
            ));
        }
        if !(1..=MAX_PASSES).contains(&passes) {
            return Err(AuthError::validation(
                format!("{field}.t"),
                format!("Must be 1 to {MAX_PASSES}."),
            ));
        }
        if !(1..=MAX_LANES).contains(&lanes) {
            return Err(AuthError::validation(
                format!("{field}.p"),
                format!("Must be 1 to {MAX_LANES}."),
            ));
        }
        Ok(Self {
            alg: alg.to_owned(),
            memory,
            passes,
            lanes,
            salt: Salt::parse(salt, &format!("{field}.salt"))?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opaque_values_check_length_and_encoding() {
        assert!(Kid::parse("AAAAAAAAAAAAAAAAAAAAAA", "kid").is_ok());
        let error = Kid::parse("AAAA", "kid").expect_err("short");
        assert!(matches!(error, AuthError::Validation { ref field, .. } if field == "kid"));
        assert!(
            Kid::parse("AAAAAAAAAAAAAAAAAAAAAB", "kid").is_err(),
            "leftover bits"
        );
        assert!(
            Kid::parse("AAAAAAAAAAAAAAAAAAAAA=", "kid").is_err(),
            "padding"
        );
        assert!(Verifier::parse(&base64::encode(&[7; 32]), "verifier").is_ok());
        assert!(Verifier::parse(&base64::encode(&[7; 31]), "verifier").is_err());
        assert!(Seal::parse(&base64::encode(&[1; 15]), "seal").is_err());
        assert!(Seal::parse(&base64::encode(&[1; 65]), "seal").is_err());
        assert!(CredentialId::parse(&base64::encode(&[1; 1024]), "id").is_err());
        assert_eq!(
            Kid::parse("AQIDBAUGBwgJCgsMDQ4PEA", "kid")
                .expect("valid")
                .bytes()[0],
            1
        );
    }

    #[test]
    fn proofs_are_redacted() {
        let proof = Proof::parse(&base64::encode(&[9; 32]), "proof").expect("valid");
        assert_eq!(format!("{proof:?}"), "Proof(..)");
        assert_eq!(proof.bytes(), &[9; 32]);
    }

    #[test]
    fn wraps_need_a_nonce_and_a_ciphertext() {
        let nonce = base64::encode(&[1; 24]);
        let sealed = base64::encode(&[2; 48]);
        assert!(Wrap::parse(&format!("{nonce}.{sealed}"), "wrap").is_ok());
        assert!(Wrap::parse(&sealed, "wrap").is_err(), "no dot");
        assert!(
            Wrap::parse(&format!("{sealed}.{sealed}"), "wrap").is_err(),
            "nonce size"
        );
        let short = base64::encode(&[2; 15]);
        assert!(Wrap::parse(&format!("{nonce}.{short}"), "wrap").is_err());
        let long = base64::encode(&[2; 257]);
        assert!(Wrap::parse(&format!("{nonce}.{long}"), "wrap").is_err());
        assert!(Wrap::parse(&format!("{nonce}.{sealed}.x"), "wrap").is_err());
    }

    #[test]
    fn slot_ids_are_canonical_uuids() {
        let text = "0195a2b4-7c1d-7e3f-8a9b-0c1d2e3f4a5b";
        assert_eq!(SlotId::parse(text, "id").expect("valid").to_string(), text);
        assert!(SlotId::parse(&text.to_uppercase(), "id").is_err());
        assert!(SlotId::parse(&text.replace('-', ""), "id").is_err());
        assert!(SlotId::parse("00000000-0000-0000-0000-000000000000", "id").is_err());
    }

    #[test]
    fn kinds_parse_and_have_limits() {
        for kind in SlotKind::ALL {
            assert_eq!(SlotKind::parse(kind.as_str(), "kind").expect("valid"), kind);
        }
        assert!(SlotKind::parse("prf", "kind").is_err());
        assert_eq!(SlotKind::Passphrase.max(), 1);
        assert_eq!(SlotKind::Password.max(), 1);
        assert_eq!(SlotKind::SecurityKey.max(), 10);
    }

    #[test]
    fn vault_schemes_are_known_ones_only() {
        assert_eq!(
            VaultScheme::parse("rsauth/v1", "scheme").expect("known"),
            VaultScheme::RsAuthV1
        );
        for text in [
            "",
            "rsauth/v2",
            "RSAUTH/V1",
            "rsauth/v1 ",
            "my-app/keyring/v1",
        ] {
            assert!(VaultScheme::parse(text, "scheme").is_err(), "{text}");
        }
    }

    #[test]
    fn schemes_and_labels_are_bounded() {
        assert!(Scheme::parse("rsauth/v1", "scheme").is_ok());
        assert!(Scheme::parse("my-app/keyring/v1", "scheme").is_ok());
        assert!(Scheme::parse("", "scheme").is_err());
        assert!(Scheme::parse("Upper", "scheme").is_err());
        assert!(Scheme::parse(&"a".repeat(65), "scheme").is_err());
        assert_eq!(
            Label::parse("Blue key", "label").expect("valid").as_str(),
            "Blue key"
        );
        assert!(Label::parse("  Blue key ", "label").is_err());
        assert!(Label::parse(&"é".repeat(64), "label").is_ok());
        assert!(Label::parse(&"é".repeat(65), "label").is_err());
        assert!(Label::parse("a\u{0}b", "label").is_err());
    }

    #[test]
    fn kdf_parameters_are_bounded() {
        let salt = base64::encode(&[3; 16]);
        assert!(KdfParams::parse("argon2id", 65536, 10, 1, &salt, "kdf").is_ok());
        let cases = [
            ("argon2i", 65536, 10, 1, "kdf.alg"),
            ("argon2id", MIN_MEMORY - 1, 10, 1, "kdf.m"),
            ("argon2id", MAX_MEMORY + 1, 10, 1, "kdf.m"),
            ("argon2id", 65536, 0, 1, "kdf.t"),
            ("argon2id", 65536, 17, 1, "kdf.t"),
            ("argon2id", 65536, 10, 0, "kdf.p"),
            ("argon2id", 65536, 10, 5, "kdf.p"),
        ];
        for (alg, memory, passes, lanes, name) in cases {
            let error = KdfParams::parse(alg, memory, passes, lanes, &salt, "kdf")
                .expect_err("out of bounds");
            assert!(
                matches!(error, AuthError::Validation { ref field, .. } if field == name),
                "{name}: {error:?}"
            );
        }
        let short = base64::encode(&[3; 8]);
        assert!(KdfParams::parse("argon2id", 65536, 10, 1, &short, "kdf").is_err());
    }
}
