//! Client data (`clientDataJSON`, WebAuthn section 5.8.1): the ceremony type, the challenge,
//! and the origin the browser saw.

use rsauth_core::values::base64;
use serde::Deserialize;

/// Longest client data accepted.
const MAX_BYTES: usize = 16 * 1024;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Raw {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(default)]
    cross_origin: Option<bool>,
    #[serde(default)]
    top_origin: Option<String>,
}

/// The fields of client data RsAuth checks.
pub(crate) struct ClientData {
    pub(crate) kind: String,
    pub(crate) challenge: Vec<u8>,
    pub(crate) origin: String,
    /// Whether the ceremony ran in a cross-origin frame (`crossOrigin`, or a `topOrigin`).
    pub(crate) cross_origin: bool,
}

impl ClientData {
    /// `None` when `bytes` is not client data.
    pub(crate) fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let raw: Raw = serde_json::from_slice(bytes).ok()?;
        Some(Self {
            kind: raw.kind,
            challenge: base64::decode(&raw.challenge)?,
            origin: raw.origin,
            cross_origin: raw.cross_origin == Some(true) || raw.top_origin.is_some(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_checked_fields() {
        let data = ClientData::parse(
            br#"{"type":"webauthn.get","challenge":"AQID","origin":"https://example.com","crossOrigin":false,"other":1}"#,
        )
        .expect("valid");
        assert_eq!(data.kind, "webauthn.get");
        assert_eq!(data.challenge, [1, 2, 3]);
        assert_eq!(data.origin, "https://example.com");
        assert!(!data.cross_origin);
        let framed = ClientData::parse(
            br#"{"type":"webauthn.get","challenge":"AQID","origin":"https://example.com","topOrigin":"https://other.org"}"#,
        )
        .expect("valid");
        assert!(framed.cross_origin);
        assert!(ClientData::parse(br#"{"type":"webauthn.get","challenge":"AQID="}"#).is_none());
        assert!(ClientData::parse(b"not json").is_none());
    }
}
