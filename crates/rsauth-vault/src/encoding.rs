//! base64url without padding, strict: one text form per byte string, as the server checks.

use data_encoding::BASE64URL_NOPAD;

use crate::error::VaultError;

pub fn encode(bytes: &[u8]) -> String {
    BASE64URL_NOPAD.encode(bytes)
}

/// Decodes base64url; `field` names the value in the error.
pub fn decode(value: &str, field: &str) -> Result<Vec<u8>, VaultError> {
    BASE64URL_NOPAD
        .decode(value.as_bytes())
        .map_err(|_| VaultError::invalid(format!("{field} is not base64url")))
}

/// Decodes base64url of exactly `N` bytes.
pub fn decode_exact<const N: usize>(value: &str, field: &str) -> Result<[u8; N], VaultError> {
    decode(value, field)?
        .try_into()
        .map_err(|_| VaultError::invalid(format!("{field} must be {N} bytes")))
}
