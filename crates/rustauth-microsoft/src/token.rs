//! Microsoft access tokens: compact JSON Web Signatures, parsed strictly. The header is read
//! before the signature check (it names the key); the claims only after it.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;

/// Longest token read. Entra ID access tokens take 1 to 3 KiB; group claims add a little.
pub(crate) const MAX_TOKEN_BYTES: usize = 16 * 1024;

/// The only signature algorithm accepted: RSA PKCS#1 v1.5 with SHA-256, which Entra ID signs
/// access tokens with. Pinning it rules out `none`, HMAC with the public key as secret, and every
/// other algorithm confusion.
const ALGORITHM: &str = "RS256";

/// Why a token was refused, for the debug log (`rustauth.microsoft.token-rejected`). Never
/// includes any part of the token.
pub(crate) type Reason = &'static str;

/// The protected header.
#[derive(Deserialize)]
struct Header {
    alg: String,
    kid: Option<String>,
    typ: Option<String>,
    /// Critical extensions; none are understood, so a token that lists any is refused.
    crit: Option<serde_json::Value>,
}

/// A token split into its parts, with the header checked.
#[derive(Debug)]
pub(crate) struct Parts<'a> {
    /// The signing key's id.
    pub(crate) kid: String,
    /// `header.payload`: the bytes the signature covers.
    pub(crate) signed: &'a str,
    /// The base64url payload, decoded only after the signature check.
    pub(crate) payload: &'a str,
    pub(crate) signature: Vec<u8>,
}

/// Splits `token` and checks its header: exactly three non-empty base64url parts, `alg` RS256,
/// a `kid`, `typ` absent or `JWT`, and no `crit`.
pub(crate) fn split(token: &str) -> Result<Parts<'_>, Reason> {
    if token.len() > MAX_TOKEN_BYTES {
        return Err("token too long");
    }
    let mut pieces = token.split('.');
    let (Some(header), Some(payload), Some(signature), None) =
        (pieces.next(), pieces.next(), pieces.next(), pieces.next())
    else {
        return Err("not three parts");
    };
    if header.is_empty() || payload.is_empty() || signature.is_empty() {
        return Err("empty part");
    }
    let signed = &token[..header.len() + 1 + payload.len()];
    let header: Header = decode(header).ok_or("malformed header")?;
    if header.alg != ALGORITHM {
        return Err("algorithm not RS256");
    }
    if header.crit.is_some() {
        return Err("critical header extensions");
    }
    if header
        .typ
        .as_deref()
        .is_some_and(|typ| !typ.eq_ignore_ascii_case("JWT"))
    {
        return Err("not a JWT");
    }
    let kid = header
        .kid
        .filter(|kid| !kid.is_empty() && kid.len() <= 256)
        .ok_or("no key id")?;
    let signature = URL_SAFE_NO_PAD
        .decode(signature)
        .map_err(|_| "malformed signature")?;
    Ok(Parts {
        kid,
        signed,
        payload,
        signature,
    })
}

/// The `aud` claim: one audience, or a list (any one must match).
#[derive(Deserialize)]
#[serde(untagged)]
pub(crate) enum Audience {
    One(String),
    Many(Vec<String>),
}

impl Audience {
    pub(crate) fn any(&self, accepted: &[String]) -> bool {
        match self {
            Self::One(audience) => accepted.contains(audience),
            Self::Many(audiences) => audiences.iter().any(|audience| accepted.contains(audience)),
        }
    }
}

/// The claims RustAuth reads. Unknown claims are ignored; a known one of the wrong type, or a
/// repeated one, fails the whole token.
#[derive(Deserialize)]
pub(crate) struct Claims {
    pub(crate) ver: Option<String>,
    pub(crate) iss: Option<String>,
    pub(crate) aud: Option<Audience>,
    /// The Application (client) id of the app that requested the token.
    pub(crate) azp: Option<String>,
    pub(crate) tid: Option<String>,
    pub(crate) oid: Option<String>,
    pub(crate) scp: Option<String>,
    pub(crate) exp: Option<i64>,
    pub(crate) nbf: Option<i64>,
    pub(crate) preferred_username: Option<String>,
    pub(crate) email: Option<String>,
    pub(crate) upn: Option<String>,
    pub(crate) name: Option<String>,
}

/// The claims of a token whose signature was checked.
pub(crate) fn claims(payload: &str) -> Result<Claims, Reason> {
    decode(payload).ok_or("malformed claims")
}

/// Decodes base64url (no padding) JSON into `T`.
fn decode<T: for<'de> Deserialize<'de>>(part: &str) -> Option<T> {
    let bytes = URL_SAFE_NO_PAD.decode(part).ok()?;
    serde_json::from_slice(&bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode(json: &str) -> String {
        URL_SAFE_NO_PAD.encode(json)
    }

    fn token(header: &str) -> String {
        format!(
            "{}.{}.{}",
            encode(header),
            encode("{}"),
            encode("signature")
        )
    }

    const GOOD: &str = r#"{"alg":"RS256","kid":"key-1","typ":"JWT"}"#;

    #[test]
    fn splits_a_well_formed_token() {
        let token = token(GOOD);
        let parts = split(&token).expect("valid");
        assert_eq!(parts.kid, "key-1");
        assert_eq!(parts.signature, b"signature");
        assert_eq!(parts.signed, format!("{}.{}", encode(GOOD), encode("{}")));
        assert_eq!(parts.payload, encode("{}"));
    }

    #[test]
    fn refuses_other_algorithms() {
        for alg in ["none", "HS256", "RS384", "PS256", "ES256", "rs256", ""] {
            let header = format!(r#"{{"alg":"{alg}","kid":"key-1"}}"#);
            assert_eq!(
                split(&token(&header)).err(),
                Some("algorithm not RS256"),
                "{alg}"
            );
        }
    }

    #[test]
    fn refuses_malformed_headers() {
        let cases = [
            (r#"{"alg":"RS256"}"#, "no key id"),
            (r#"{"alg":"RS256","kid":""}"#, "no key id"),
            (
                r#"{"alg":"RS256","kid":"k","crit":["exp"]}"#,
                "critical header extensions",
            ),
            (r#"{"alg":"RS256","kid":"k","typ":"at+jwt"}"#, "not a JWT"),
            (
                r#"{"alg":"RS256","alg":"none","kid":"k"}"#,
                "malformed header",
            ),
            (r#"{"kid":"k"}"#, "malformed header"),
            ("not json", "malformed header"),
        ];
        for (header, reason) in cases {
            assert_eq!(split(&token(header)).err(), Some(reason), "{header}");
        }
    }

    #[test]
    fn refuses_tokens_that_are_not_three_base64url_parts() {
        let header = encode(GOOD);
        let cases = [
            String::from("a.b"),
            format!("{header}.e30.c2ln.extra"),
            format!("{header}..c2ln"),
            format!("{header}.e30."),
            format!("{header}=.e30.c2ln"),
            format!("{header}.e30.c2ln="),
            format!("{header}.e30.c2l+"),
            "x".repeat(MAX_TOKEN_BYTES + 1),
        ];
        for token in cases {
            assert!(split(&token).is_err(), "{token}");
        }
    }

    #[test]
    fn reads_one_or_many_audiences() {
        let accepted = vec!["api://app".to_owned()];
        let one: Claims = serde_json::from_str(r#"{"aud":"api://app"}"#).expect("valid");
        assert!(one.aud.expect("set").any(&accepted));
        let many: Claims = serde_json::from_str(r#"{"aud":["other","api://app"]}"#).expect("valid");
        assert!(many.aud.expect("set").any(&accepted));
        let none: Claims = serde_json::from_str(r#"{"aud":["other"]}"#).expect("valid");
        assert!(!none.aud.expect("set").any(&accepted));
    }

    #[test]
    fn claims_of_the_wrong_type_fail_the_token() {
        for payload in [
            r#"{"exp":"soon"}"#,
            r#"{"scp":["a"]}"#,
            r#"{"exp":1.5}"#,
            r#"{"tid":"a","tid":"b"}"#,
        ] {
            assert!(claims(&encode(payload)).is_err(), "{payload}");
        }
        assert!(claims(&encode(r#"{"unknown":[1,2],"exp":1}"#)).is_ok());
    }
}
