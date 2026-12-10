//! Authenticator data (WebAuthn section 6.1): the relying party id hash, the flags, the
//! signature counter, and at registration the attested credential.

use crate::cbor::{self, Value};
use crate::cose::PublicKey;

/// Flag UP: the user was present.
pub(crate) const PRESENT: u8 = 0x01;
/// Flag UV: the user was verified (PIN, biometric).
pub(crate) const VERIFIED: u8 = 0x04;
/// Flag BE: the credential may be backed up (synced).
pub(crate) const BACKUP_ELIGIBLE: u8 = 0x08;
/// Flag BS: the credential is backed up now.
pub(crate) const BACKUP_STATE: u8 = 0x10;
/// Flag AT: attested credential data follows.
const ATTESTED: u8 = 0x40;
/// Flag ED: extension data follows.
const EXTENSIONS: u8 = 0x80;
/// Longest credential id (WebAuthn's limit).
const MAX_CREDENTIAL_ID: usize = 1023;

/// The credential an authenticator attests to at registration.
#[derive(Clone, Debug)]
pub(crate) struct Credential {
    pub(crate) aaguid: Vec<u8>,
    pub(crate) id: Vec<u8>,
    /// The COSE key as the authenticator encoded it.
    pub(crate) public_key: Vec<u8>,
    pub(crate) key: PublicKey,
}

/// Parsed authenticator data.
#[derive(Clone, Debug)]
pub(crate) struct AuthenticatorData {
    pub(crate) rp_id_hash: [u8; 32],
    pub(crate) flags: u8,
    pub(crate) sign_count: u32,
    pub(crate) credential: Option<Credential>,
}

/// Why authenticator data does not parse.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DataError {
    /// Not well-formed.
    Malformed,
    /// Well-formed, but the credential's key is of an unsupported type or algorithm.
    Algorithm,
}

impl AuthenticatorData {
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, DataError> {
        let (head, mut rest) = bytes
            .split_first_chunk::<37>()
            .ok_or(DataError::Malformed)?;
        let (rp_id_hash, tail) = head.split_first_chunk::<32>().ok_or(DataError::Malformed)?;
        let flags = tail[0];
        let sign_count = u32::from_be_bytes([tail[1], tail[2], tail[3], tail[4]]);
        let credential = if flags & ATTESTED != 0 {
            let (credential, after) = credential(rest)?;
            rest = after;
            Some(credential)
        } else {
            None
        };
        if flags & EXTENSIONS != 0 {
            let (extensions, used) = cbor::decode_prefix(rest).map_err(|_| DataError::Malformed)?;
            if !matches!(extensions, Value::Map(_)) {
                return Err(DataError::Malformed);
            }
            rest = &rest[used..];
        }
        if !rest.is_empty() || (flags & BACKUP_STATE != 0 && flags & BACKUP_ELIGIBLE == 0) {
            return Err(DataError::Malformed);
        }
        Ok(Self {
            rp_id_hash: *rp_id_hash,
            flags,
            sign_count,
            credential,
        })
    }

    pub(crate) fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }
}

/// The attested credential data at the start of `bytes`, and what follows it.
fn credential(bytes: &[u8]) -> Result<(Credential, &[u8]), DataError> {
    let (aaguid, rest) = bytes
        .split_first_chunk::<16>()
        .ok_or(DataError::Malformed)?;
    let (length, rest) = rest.split_first_chunk::<2>().ok_or(DataError::Malformed)?;
    let length = usize::from(u16::from_be_bytes(*length));
    if length == 0 || length > MAX_CREDENTIAL_ID || rest.len() < length {
        return Err(DataError::Malformed);
    }
    let (id, rest) = rest.split_at(length);
    let (value, used) = cbor::decode_prefix(rest).map_err(|_| DataError::Malformed)?;
    let key = PublicKey::parse(&value).ok_or(DataError::Algorithm)?;
    Ok((
        Credential {
            aaguid: aaguid.to_vec(),
            id: id.to_vec(),
            public_key: rest[..used].to_vec(),
            key,
        },
        &rest[used..],
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_an_assertion_and_refuses_leftovers() {
        let mut bytes = vec![7u8; 32];
        bytes.extend([PRESENT | VERIFIED, 0, 0, 1, 2]);
        let data = AuthenticatorData::parse(&bytes).expect("valid");
        assert_eq!(data.rp_id_hash, [7; 32]);
        assert!(data.has(PRESENT) && data.has(VERIFIED) && !data.has(BACKUP_STATE));
        assert_eq!(data.sign_count, 258);
        assert!(data.credential.is_none());
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(
            AuthenticatorData::parse(&longer).err(),
            Some(DataError::Malformed)
        );
        assert!(AuthenticatorData::parse(&bytes[..36]).is_err());
        // Backed up but not eligible.
        bytes[32] = PRESENT | BACKUP_STATE;
        assert!(AuthenticatorData::parse(&bytes).is_err());
        // Extensions announced but missing.
        bytes[32] = PRESENT | EXTENSIONS;
        assert!(AuthenticatorData::parse(&bytes).is_err());
        bytes.push(0xa0);
        assert!(AuthenticatorData::parse(&bytes).is_ok());
        // Attested data announced but missing.
        bytes[32] = PRESENT | ATTESTED;
        assert!(AuthenticatorData::parse(&bytes).is_err());
    }
}
