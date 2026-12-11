//! [`Server`]: the core `OpaqueServer` port on opaque-ke.

use opaque_ke::{
    CredentialFinalization, CredentialRequest, RegistrationRequest, RegistrationUpload,
    ServerLogin, ServerLoginParameters, ServerRegistration, ServerSetup,
};
use rand_core::OsRng;
use rsauth_core::values::base64;
use rsauth_core::{AuthError, AuthResult, OpaqueServer};

use crate::suite::{SUITE, Suite};

/// The server side of OPAQUE-3DH with the crate's suite. Stateless: every call reads the setup
/// it is given, and the core keeps the login states it returns. Logins and registrations use the
/// default identifiers (the two public keys) and no context, as `@serenity-kit/opaque` does by
/// default.
#[derive(Debug, Clone, Copy, Default)]
pub struct Server;

impl Server {
    /// The server.
    pub fn new() -> Self {
        Self
    }
}

/// A new random server setup (the OPRF seed, the server's key pair, and the key pair of fake
/// records) for `AUTH_OPAQUE_SETUP`: the suite's name, a colon, and the setup as base64url
/// without padding (`opaque-v1:...`). The server refuses at startup a setup of another suite.
/// Every record depends on it, so keep it as long as the records and as secret as a signing
/// key.
pub fn generate_setup() -> String {
    format!(
        "{SUITE}:{}",
        base64::encode(&ServerSetup::<Suite>::new(&mut OsRng).serialize())
    )
}

fn setup(bytes: &[u8]) -> AuthResult<ServerSetup<Suite>> {
    ServerSetup::<Suite>::deserialize(bytes)
        .map_err(|error| AuthError::internal("rsauth.opaque.setup-invalid", error.to_string()))
}

impl OpaqueServer for Server {
    fn suite(&self) -> &'static str {
        SUITE
    }

    fn public_key(&self, setup_bytes: &[u8]) -> AuthResult<Vec<u8>> {
        Ok(setup(setup_bytes)?.keypair().public().serialize().to_vec())
    }

    fn register(
        &self,
        setup_bytes: &[u8],
        request: &[u8],
        identifier: &[u8],
    ) -> AuthResult<Option<Vec<u8>>> {
        let setup = setup(setup_bytes)?;
        let Ok(request) = RegistrationRequest::<Suite>::deserialize(request) else {
            return Ok(None);
        };
        Ok(ServerRegistration::start(&setup, request, identifier)
            .ok()
            .map(|result| result.message.serialize().to_vec()))
    }

    fn record(&self, upload: &[u8]) -> Option<Vec<u8>> {
        let upload = RegistrationUpload::<Suite>::deserialize(upload).ok()?;
        Some(ServerRegistration::finish(upload).serialize().to_vec())
    }

    fn start(
        &self,
        setup_bytes: &[u8],
        record: Option<&[u8]>,
        request: &[u8],
        identifier: &[u8],
    ) -> AuthResult<Option<(Vec<u8>, Vec<u8>)>> {
        let setup = setup(setup_bytes)?;
        let record = record
            .map(ServerRegistration::<Suite>::deserialize)
            .transpose()
            .map_err(|error| {
                AuthError::internal("rsauth.opaque.record-invalid", error.to_string())
            })?;
        let Ok(request) = CredentialRequest::<Suite>::deserialize(request) else {
            return Ok(None);
        };
        let Ok(result) = ServerLogin::start(
            &mut OsRng,
            &setup,
            record,
            request,
            identifier,
            ServerLoginParameters::default(),
        ) else {
            return Ok(None);
        };
        Ok(Some((
            result.state.serialize().to_vec(),
            result.message.serialize().to_vec(),
        )))
    }

    fn finish(&self, state: &[u8], finalization: &[u8]) -> bool {
        let Ok(state) = ServerLogin::<Suite>::deserialize(state) else {
            return false;
        };
        let Ok(finalization) = CredentialFinalization::<Suite>::deserialize(finalization) else {
            return false;
        };
        state
            .finish(finalization, ServerLoginParameters::default())
            .is_ok()
    }
}
