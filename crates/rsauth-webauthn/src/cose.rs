//! COSE public keys (RFC 9052, RFC 9053) of the supported algorithms, and their signature
//! checks on ring.

use ring::signature::{
    ECDSA_P256_SHA256_ASN1, ED25519, RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents,
    UnparsedPublicKey,
};
use rsauth_core::{EDDSA, ES256, RS256};

use crate::cbor::{self, Value};

/// COSE key labels and values.
const KTY: i128 = 1;
const ALG: i128 = 3;
const CRV: i128 = -1;
const X: i128 = -2;
const Y: i128 = -3;
const RSA_N: i128 = -1;
const RSA_E: i128 = -2;
const KTY_OKP: i128 = 1;
const KTY_EC2: i128 = 2;
const KTY_RSA: i128 = 3;
const CRV_P256: i128 = 1;
const CRV_ED25519: i128 = 6;
/// Shortest RSA modulus accepted, in bytes (2048 bits).
const MIN_RSA_BYTES: usize = 256;

/// A public key of a supported algorithm.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum PublicKey {
    /// ES256: the uncompressed P-256 point (`0x04`, x, y).
    Es256(Vec<u8>),
    /// EdDSA with Ed25519: the 32-byte key.
    EdDsa(Vec<u8>),
    /// RS256: the modulus and the exponent, big endian.
    Rs256 { n: Vec<u8>, e: Vec<u8> },
}

impl PublicKey {
    /// The key a COSE key encodes, when its type, algorithm, and curve are supported.
    pub(crate) fn parse(value: &Value) -> Option<Self> {
        let kty = value.int_key(KTY)?.as_integer()?;
        let alg = i64::try_from(value.int_key(ALG)?.as_integer()?).ok()?;
        let bytes = |label: i128| value.int_key(label).and_then(Value::as_bytes);
        match (kty, alg) {
            (KTY_EC2, ES256) => {
                let (x, y) = (bytes(X)?, bytes(Y)?);
                if value.int_key(CRV)?.as_integer()? != CRV_P256 || x.len() != 32 || y.len() != 32 {
                    return None;
                }
                Some(Self::Es256([&[4u8][..], x, y].concat()))
            }
            (KTY_OKP, EDDSA) => {
                let x = bytes(X)?;
                (value.int_key(CRV)?.as_integer()? == CRV_ED25519 && x.len() == 32)
                    .then(|| Self::EdDsa(x.to_vec()))
            }
            (KTY_RSA, RS256) => {
                let (n, e) = (strip(bytes(RSA_N)?), strip(bytes(RSA_E)?));
                (n.len() >= MIN_RSA_BYTES && !e.is_empty() && e.len() <= 4).then(|| Self::Rs256 {
                    n: n.to_vec(),
                    e: e.to_vec(),
                })
            }
            _ => None,
        }
    }

    /// The key a stored COSE key encodes.
    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        Self::parse(&cbor::decode(bytes).ok()?)
    }

    /// The COSE algorithm.
    pub(crate) fn algorithm(&self) -> i64 {
        match self {
            Self::Es256(_) => ES256,
            Self::EdDsa(_) => EDDSA,
            Self::Rs256 { .. } => RS256,
        }
    }

    /// Whether `signature` (ASN.1 DER for ES256) signs `message` under this key.
    pub(crate) fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        match self {
            Self::Es256(point) => UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
                .verify(message, signature)
                .is_ok(),
            Self::EdDsa(key) => UnparsedPublicKey::new(&ED25519, key)
                .verify(message, signature)
                .is_ok(),
            Self::Rs256 { n, e } => RsaPublicKeyComponents { n, e }
                .verify(&RSA_PKCS1_2048_8192_SHA256, message, signature)
                .is_ok(),
        }
    }
}

/// Big-endian integer bytes without leading zeros.
fn strip(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len());
    &bytes[start..]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(entries: Vec<(i128, Value)>) -> Value {
        Value::Map(
            entries
                .into_iter()
                .map(|(key, value)| (Value::Integer(key), value))
                .collect(),
        )
    }

    #[test]
    fn reads_supported_keys_and_refuses_others() {
        let ec = map(vec![
            (KTY, Value::Integer(KTY_EC2)),
            (ALG, Value::Integer(-7)),
            (CRV, Value::Integer(CRV_P256)),
            (X, Value::Bytes(vec![1; 32])),
            (Y, Value::Bytes(vec![2; 32])),
        ]);
        let key = PublicKey::parse(&ec).expect("ES256");
        assert_eq!(key.algorithm(), ES256);
        let okp = map(vec![
            (KTY, Value::Integer(KTY_OKP)),
            (ALG, Value::Integer(-8)),
            (CRV, Value::Integer(CRV_ED25519)),
            (X, Value::Bytes(vec![3; 32])),
        ]);
        assert_eq!(PublicKey::parse(&okp).expect("EdDSA").algorithm(), EDDSA);
        let rsa = map(vec![
            (KTY, Value::Integer(KTY_RSA)),
            (ALG, Value::Integer(-257)),
            (RSA_N, Value::Bytes([vec![0], vec![0xc5; 256]].concat())),
            (RSA_E, Value::Bytes(vec![1, 0, 1])),
        ]);
        assert_eq!(PublicKey::parse(&rsa).expect("RS256").algorithm(), RS256);
        // A short RSA key, the P-384 curve, and an EC key under another algorithm.
        let short = map(vec![
            (KTY, Value::Integer(KTY_RSA)),
            (ALG, Value::Integer(-257)),
            (RSA_N, Value::Bytes(vec![0xc5; 128])),
            (RSA_E, Value::Bytes(vec![1, 0, 1])),
        ]);
        assert!(PublicKey::parse(&short).is_none());
        let p384 = map(vec![
            (KTY, Value::Integer(KTY_EC2)),
            (ALG, Value::Integer(-7)),
            (CRV, Value::Integer(2)),
            (X, Value::Bytes(vec![1; 32])),
            (Y, Value::Bytes(vec![2; 32])),
        ]);
        assert!(PublicKey::parse(&p384).is_none());
        let es384 = map(vec![
            (KTY, Value::Integer(KTY_EC2)),
            (ALG, Value::Integer(-35)),
            (CRV, Value::Integer(CRV_P256)),
            (X, Value::Bytes(vec![1; 32])),
            (Y, Value::Bytes(vec![2; 32])),
        ]);
        assert!(PublicKey::parse(&es384).is_none());
        assert!(PublicKey::decode(&[0xff]).is_none());
    }
}
