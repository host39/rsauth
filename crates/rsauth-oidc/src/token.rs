//! ID tokens: compact JSON Web Signatures, parsed strictly. The header is read before the
//! signature check (it names the algorithm and the key); the claims only after it.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;

/// Longest token read.
pub(crate) const MAX_TOKEN_BYTES: usize = 16 * 1024;

/// Why a token was refused, for the debug log (`rsauth.oidc.token-rejected`). Never includes any
/// part of the token.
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
    /// The signature algorithm, one of the accepted ones.
    pub(crate) alg: String,
    /// The signing key's id.
    pub(crate) kid: String,
    /// `header.payload`: the bytes the signature covers.
    pub(crate) signed: &'a str,
    /// The base64url payload, decoded only after the signature check.
    pub(crate) payload: &'a str,
    pub(crate) signature: Vec<u8>,
}

/// Splits `token` and checks its header: exactly three non-empty base64url parts, `alg` one of
/// `algorithms` (which never hold `none` or an HMAC algorithm; both are refused here again), a
/// `kid`, `typ` absent or `JWT`, and no `crit`.
pub(crate) fn split<'a>(token: &'a str, algorithms: &[String]) -> Result<Parts<'a>, Reason> {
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
    let symmetric = header.alg.eq_ignore_ascii_case("none")
        || header.alg.to_ascii_uppercase().starts_with("HS");
    if symmetric || !algorithms.contains(&header.alg) {
        return Err("algorithm not accepted");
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
        alg: header.alg,
        kid,
        signed,
        payload,
        signature,
    })
}

/// The `aud` claim: one audience, or a list.
#[derive(Deserialize)]
#[serde(untagged)]
pub(crate) enum Audience {
    One(String),
    Many(Vec<String>),
}

impl Audience {
    pub(crate) fn contains(&self, client: &str) -> bool {
        match self {
            Self::One(audience) => audience == client,
            Self::Many(audiences) => audiences.iter().any(|audience| audience == client),
        }
    }

    /// Whether it lists more than one audience (then `azp` must name the client).
    pub(crate) fn many(&self) -> bool {
        matches!(self, Self::Many(audiences) if audiences.len() > 1)
    }
}

/// The claims RsAuth reads. Unknown claims are ignored; a known one of the wrong type, or a
/// repeated one, fails the whole token.
#[derive(Deserialize)]
pub(crate) struct Claims {
    pub(crate) iss: Option<String>,
    pub(crate) sub: Option<String>,
    pub(crate) aud: Option<Audience>,
    pub(crate) azp: Option<String>,
    pub(crate) exp: Option<i64>,
    pub(crate) nbf: Option<i64>,
    pub(crate) iat: Option<i64>,
    pub(crate) nonce: Option<String>,
    pub(crate) preferred_username: Option<String>,
    pub(crate) name: Option<String>,
    pub(crate) email: Option<String>,
    /// The hosted domain (Google Workspace and Cloud Identity accounts).
    pub(crate) hd: Option<String>,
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

    fn accepted() -> Vec<String> {
        vec!["RS256".to_owned(), "ES256".to_owned()]
    }

    #[test]
    fn splits_a_well_formed_token() {
        let header = r#"{"alg":"ES256","kid":"key-1","typ":"JWT"}"#;
        let token = token(header);
        let parts = split(&token, &accepted()).expect("valid");
        assert_eq!(parts.alg, "ES256");
        assert_eq!(parts.kid, "key-1");
        assert_eq!(parts.signature, b"signature");
        assert_eq!(parts.signed, format!("{}.{}", encode(header), encode("{}")));
    }

    #[test]
    fn refuses_algorithms_that_are_not_accepted() {
        for alg in ["none", "None", "HS256", "hs256", "RS384", "es256", ""] {
            let header = format!(r#"{{"alg":"{alg}","kid":"key-1"}}"#);
            assert_eq!(
                split(&token(&header), &accepted()).err(),
                Some("algorithm not accepted"),
                "{alg}"
            );
        }
        // Even a misconfigured list never lets `none` or HMAC through.
        let unsafe_list = vec!["none".to_owned(), "HS256".to_owned()];
        for alg in ["none", "HS256"] {
            let header = format!(r#"{{"alg":"{alg}","kid":"key-1"}}"#);
            assert!(split(&token(&header), &unsafe_list).is_err(), "{alg}");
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
            ("not json", "malformed header"),
        ];
        for (header, reason) in cases {
            assert_eq!(
                split(&token(header), &accepted()).err(),
                Some(reason),
                "{header}"
            );
        }
    }

    #[test]
    fn refuses_tokens_that_are_not_three_base64url_parts() {
        let header = encode(r#"{"alg":"RS256","kid":"k"}"#);
        for token in [
            String::from("a.b"),
            format!("{header}.e30.c2ln.extra"),
            format!("{header}..c2ln"),
            format!("{header}.e30.c2ln="),
            "x".repeat(MAX_TOKEN_BYTES + 1),
        ] {
            assert!(split(&token, &accepted()).is_err(), "{token}");
        }
    }

    #[test]
    fn reads_one_or_many_audiences() {
        let one: Claims = serde_json::from_str(r#"{"aud":"my-app"}"#).expect("valid");
        let one = one.aud.expect("set");
        assert!(one.contains("my-app") && !one.many());
        let many: Claims = serde_json::from_str(r#"{"aud":["other","my-app"]}"#).expect("valid");
        let many = many.aud.expect("set");
        assert!(many.contains("my-app") && many.many());
        assert!(!many.contains("my"));
    }

    #[test]
    fn claims_of_the_wrong_type_fail_the_token() {
        for payload in [
            r#"{"exp":"soon"}"#,
            r#"{"nonce":1}"#,
            r#"{"sub":"a","sub":"b"}"#,
        ] {
            assert!(claims(&encode(payload)).is_err(), "{payload}");
        }
        assert!(claims(&encode(r#"{"unknown":[1,2],"exp":1}"#)).is_ok());
    }
}
