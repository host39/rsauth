//! Just enough DER (X.690) to find the subject public key of an X.509 certificate (RFC 5280),
//! for `packed` attestation with `x5c`. The certificate itself is not validated: RsAuth checks
//! no chain and takes no decision on the authenticator model.

use crate::cose::PublicKey;

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OID: u8 = 0x06;
/// `[0]` (the certificate version).
const VERSION: u8 = 0xa0;
/// 1.2.840.10045.2.1, an elliptic curve key.
const EC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// 1.2.840.10045.3.1.7, the P-256 curve.
const P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
/// 1.2.840.113549.1.1.1, an RSA key.
const RSA_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
/// 1.3.101.112, an Ed25519 key.
const ED25519_KEY: &[u8] = &[0x2b, 0x65, 0x70];

/// One tag-length-value element at the start of `bytes`: its tag, its content, and the rest.
fn element(bytes: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = bytes.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let width = usize::from(first & 0x7f);
        if width == 0 || width > 4 || rest.len() < width {
            return None;
        }
        let (length, rest) = rest.split_at(width);
        let length = length
            .iter()
            .fold(0usize, |value, byte| (value << 8) | usize::from(*byte));
        (length, rest)
    };
    if rest.len() < length {
        return None;
    }
    let (content, rest) = rest.split_at(length);
    Some((tag, content, rest))
}

/// The content of an element with tag `expected`, and the rest.
fn expect(bytes: &[u8], expected: u8) -> Option<(&[u8], &[u8])> {
    let (tag, content, rest) = element(bytes)?;
    (tag == expected).then_some((content, rest))
}

/// The subject public key of a DER certificate, when it is a P-256, RSA, or Ed25519 key; for
/// RSA, the modulus and exponent are read from the `RSAPublicKey`.
pub(crate) fn subject_key(certificate: &[u8]) -> Option<PublicKey> {
    let (certificate, _) = expect(certificate, SEQUENCE)?;
    let (tbs, _) = expect(certificate, SEQUENCE)?;
    let mut fields = tbs;
    if let Some((VERSION, _, rest)) = element(fields) {
        fields = rest;
    }
    let (_, fields) = expect(fields, INTEGER)?;
    // Signature algorithm, issuer, validity, subject.
    let (_, fields) = expect(fields, SEQUENCE)?;
    let (_, fields) = expect(fields, SEQUENCE)?;
    let (_, fields) = expect(fields, SEQUENCE)?;
    let (_, fields) = expect(fields, SEQUENCE)?;
    let (spki, _) = expect(fields, SEQUENCE)?;
    let (algorithm, rest) = expect(spki, SEQUENCE)?;
    let (bits, _) = expect(rest, BIT_STRING)?;
    let (&unused, key) = bits.split_first()?;
    if unused != 0 {
        return None;
    }
    let (oid, parameters) = expect(algorithm, OID)?;
    match oid {
        EC_KEY => {
            let (curve, _) = expect(parameters, OID)?;
            (curve == P256 && key.len() == 65 && key[0] == 4)
                .then(|| PublicKey::Es256(key.to_vec()))
        }
        ED25519_KEY => (key.len() == 32).then(|| PublicKey::EdDsa(key.to_vec())),
        RSA_KEY => {
            let (rsa, _) = expect(key, SEQUENCE)?;
            let (n, rest) = expect(rsa, INTEGER)?;
            let (e, _) = expect(rest, INTEGER)?;
            let n = trim(n);
            let e = trim(e);
            (n.len() >= 256 && !e.is_empty() && e.len() <= 4).then(|| PublicKey::Rs256 {
                n: n.to_vec(),
                e: e.to_vec(),
            })
        }
        _ => None,
    }
}

/// A DER integer's bytes without leading zeros.
fn trim(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len());
    &bytes[start..]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_long_lengths_and_refuses_truncation() {
        let mut long = vec![0x04, 0x81, 200];
        long.extend([1u8; 200]);
        let (tag, content, rest) = element(&long).expect("valid");
        assert_eq!((tag, content.len(), rest.len()), (0x04, 200, 0));
        assert!(element(&long[..100]).is_none());
        assert!(element(&[0x04, 0x80]).is_none());
        assert!(subject_key(&[0x30, 0x00]).is_none());
    }
}
