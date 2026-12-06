//! Attestation objects (WebAuthn section 6.5) and the statement formats RsAuth accepts:
//! `none`, and `packed` (section 8.2) with self attestation or an `x5c` certificate.
//!
//! Attestation is checked for integrity only: a `packed` signature must verify, but the
//! certificate chain is not checked against trust anchors, so the authenticator model is not
//! proven. RsAuth asks browsers for `attestation: "none"` and takes no decision on the model.

use rsauth_core::Rejection;

use crate::cbor::{self, Value};
use crate::data::Credential;
use crate::der;

/// Longest attestation object accepted.
const MAX_BYTES: usize = 64 * 1024;

/// A decoded attestation object.
pub(crate) struct AttestationObject {
    pub(crate) format: String,
    pub(crate) statement: Value,
    pub(crate) auth_data: Vec<u8>,
}

impl AttestationObject {
    pub(crate) fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let value = cbor::decode(bytes).ok()?;
        let format = value.text_key("fmt")?.as_text()?.to_owned();
        let statement = value.text_key("attStmt")?.clone();
        let auth_data = value.text_key("authData")?.as_bytes()?.to_vec();
        matches!(statement, Value::Map(_)).then_some(Self {
            format,
            statement,
            auth_data,
        })
    }

    /// Checks the statement over the authenticator data and the client data hash.
    pub(crate) fn verify(
        &self,
        credential: &Credential,
        client_hash: &[u8],
    ) -> Result<(), Rejection> {
        match self.format.as_str() {
            "none" if self.statement == Value::Map(Vec::new()) => Ok(()),
            "packed" => self.packed(credential, client_hash),
            _ => Err(Rejection::Attestation),
        }
    }

    fn packed(&self, credential: &Credential, client_hash: &[u8]) -> Result<(), Rejection> {
        let statement = &self.statement;
        let algorithm = statement
            .text_key("alg")
            .and_then(Value::as_integer)
            .and_then(|alg| i64::try_from(alg).ok())
            .ok_or(Rejection::Attestation)?;
        let signature = statement
            .text_key("sig")
            .and_then(Value::as_bytes)
            .ok_or(Rejection::Attestation)?;
        let key = match statement.text_key("x5c") {
            None => credential.key.clone(),
            Some(Value::Array(chain)) => chain
                .first()
                .and_then(Value::as_bytes)
                .and_then(der::subject_key)
                .ok_or(Rejection::Attestation)?,
            Some(_) => return Err(Rejection::Attestation),
        };
        // Self attestation signs with the credential's own key, so `alg` must be its algorithm.
        if key.algorithm() != algorithm {
            return Err(Rejection::Attestation);
        }
        let message = [self.auth_data.as_slice(), client_hash].concat();
        if key.verify(&message, signature) {
            Ok(())
        } else {
            Err(Rejection::Attestation)
        }
    }
}
