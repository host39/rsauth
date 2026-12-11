//! Authenticator app codes (TOTP, RFC 6238, on HOTP, RFC 4226): time steps, the dynamic
//! truncation of an HMAC-SHA1 into six digits, base32 secrets, and the `otpauth://` URI that
//! authenticator apps scan. The HMAC itself comes from the [`MfaCrypto`] port, so this crate
//! stays free of crypto crates.

use chrono::{DateTime, Utc};

use crate::ports::MfaCrypto;
use crate::values::same;

/// Seconds per time step.
pub const STEP_SECS: i64 = 30;
/// Digits per code.
pub const DIGITS: usize = 6;
/// Bytes of a new secret (160 bits, the RFC 4226 recommendation).
pub const SECRET_BYTES: usize = 20;
const MODULUS: u32 = 1_000_000;
/// RFC 4648 base32 alphabet, as authenticator apps expect it.
const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// The time step `now` falls in: whole steps since the Unix epoch.
pub fn step(now: DateTime<Utc>) -> i64 {
    now.timestamp().div_euclid(STEP_SECS)
}

/// The code of `secret` for time step `step` (RFC 4226 dynamic truncation, six digits).
pub fn code(crypto: &dyn MfaCrypto, secret: &[u8], step: i64) -> u32 {
    let mac = crypto.hmac_sha1(secret, &step.to_be_bytes());
    let offset = usize::from(mac[19] & 0x0f);
    let binary = u32::from_be_bytes([
        mac[offset],
        mac[offset + 1],
        mac[offset + 2],
        mac[offset + 3],
    ]) & 0x7fff_ffff;
    binary % MODULUS
}

/// The first of `steps` whose code is `code`, or `None`. Every step's code is computed and
/// compared in constant time ([`same`]), so timing tells neither which step matched nor how
/// close a wrong code came.
pub fn find(
    crypto: &dyn MfaCrypto,
    secret: &[u8],
    steps: impl IntoIterator<Item = i64>,
    code: u32,
) -> Option<i64> {
    steps.into_iter().fold(None, |found, step| {
        let hit = same(
            &self::code(crypto, secret, step).to_be_bytes(),
            &code.to_be_bytes(),
        );
        found.or(hit.then_some(step))
    })
}

/// The code as an app shows it: six digits with leading zeros.
pub fn format(code: u32) -> String {
    format!("{code:06}")
}

/// A typed code, or `None` when it cannot be one: six ASCII digits, spaces ignored.
pub fn read(input: &str) -> Option<u32> {
    if input.len() > 4 * DIGITS {
        return None;
    }
    let digits: String = input.chars().filter(|char| *char != ' ').collect();
    if digits.len() != DIGITS || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// `bytes` as RFC 4648 base32 without padding.
pub fn base32(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for byte in bytes {
        buffer = (buffer << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(BASE32[((buffer >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(BASE32[((buffer << (5 - bits)) & 31) as usize]));
    }
    out
}

/// The `otpauth://totp/` URI authenticator apps scan: label `issuer:account`, the base32
/// secret, and the parameters of RFC 6238 as RsAuth uses them.
pub fn uri(issuer: &str, account: &str, secret: &str) -> String {
    let issuer = escape(issuer);
    format!(
        "otpauth://totp/{issuer}:{}?secret={secret}&issuer={issuer}&algorithm=SHA1&digits={DIGITS}&period={STEP_SECS}",
        escape(account)
    )
}

/// Percent-encodes everything but the unreserved characters of RFC 3986.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeTokens;

    #[test]
    fn matches_the_rfc_6238_sha1_vectors() {
        // The fake's HMAC-SHA1 is the real one; the six-digit codes are the last six digits of
        // the RFC's eight-digit ones.
        let crypto = FakeTokens::default();
        let secret = b"12345678901234567890";
        for (time, expected) in [
            (59, "287082"),
            (1_111_111_109, "081804"),
            (1_111_111_111, "050471"),
            (1_234_567_890, "005924"),
            (2_000_000_000, "279037"),
            (20_000_000_000, "353130"),
        ] {
            let now = DateTime::from_timestamp(time, 0).expect("valid time");
            assert_eq!(
                format(code(&crypto, secret, step(now))),
                expected,
                "T = {time}"
            );
        }
    }

    #[test]
    fn finds_the_first_matching_step_only() {
        let crypto = FakeTokens::default();
        let secret = b"12345678901234567890";
        let wanted = code(&crypto, secret, 41);
        assert_eq!(find(&crypto, secret, 39..=43, wanted), Some(41));
        assert_eq!(find(&crypto, secret, 42..=43, wanted), None);
        assert_eq!(find(&crypto, secret, 39..=43, (wanted + 1) % MODULUS), None);
        assert_eq!(find(&crypto, secret, std::iter::empty(), wanted), None);
    }

    #[test]
    fn steps_are_thirty_seconds() {
        let at = |secs| DateTime::from_timestamp(secs, 0).expect("valid");
        assert_eq!(step(at(59)), 1);
        assert_eq!(step(at(60)), 2);
        assert_eq!(step(at(1_111_111_109)), 37_037_036);
    }

    #[test]
    fn reads_six_digits() {
        assert_eq!(read("123456"), Some(123_456));
        assert_eq!(read("012 345"), Some(12_345));
        assert_eq!(read("12345"), None);
        assert_eq!(read("1234567"), None);
        assert_eq!(read("12a456"), None);
        assert_eq!(read("１２３４５６"), None);
        assert_eq!(read(&" ".repeat(100)), None);
        assert_eq!(format(12_345), "012345");
    }

    #[test]
    fn encodes_base32_like_rfc_4648() {
        assert_eq!(base32(b""), "");
        assert_eq!(base32(b"f"), "MY");
        assert_eq!(base32(b"fo"), "MZXQ");
        assert_eq!(base32(b"foo"), "MZXW6");
        assert_eq!(base32(b"foob"), "MZXW6YQ");
        assert_eq!(base32(b"fooba"), "MZXW6YTB");
        assert_eq!(base32(b"foobar"), "MZXW6YTBOI");
        assert_eq!(base32(b"12345678901234567890").len(), 32);
    }

    #[test]
    fn builds_the_otpauth_uri() {
        assert_eq!(
            uri("My App", "jane@example.com", "JBSWY3DP"),
            "otpauth://totp/My%20App:jane%40example.com?secret=JBSWY3DP&issuer=My%20App&algorithm=SHA1&digits=6&period=30"
        );
    }
}
