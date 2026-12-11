//! [`Registration`] and [`Login`]: a Rust client of the crate's suite. The server never sees the
//! password: registration sends a blinded request and then the record the client sealed, and a
//! login proves the password through the key exchange.

use opaque_ke::{
    ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialResponse, Identifiers, RegistrationResponse,
};
use rand_core::OsRng;
use rsauth_core::{AuthError, Password};
use zeroize::{Zeroize, Zeroizing};

use crate::suite::{Stretch, Suite};

/// Why a client step failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ClientError {
    /// The new password breaks the password policy (12 to 256 bytes).
    #[error(transparent)]
    Password(AuthError),
    /// The server's message does not parse.
    #[error("The server's OPAQUE message is malformed.")]
    Malformed,
    /// The password is wrong, or the server is not the one the record was made with.
    #[error("The password does not open the server's record.")]
    Rejected,
    /// The key stretching or the protocol failed on the client.
    #[error("The OPAQUE client failed.")]
    Failed,
}

/// The first half of a registration: send [`Registration::start`]'s request to the server
/// (`registrationRequest`), then finish with its answer.
pub struct Registration {
    state: ClientRegistration<Suite>,
}

/// The result of [`Registration::finish`].
#[non_exhaustive]
pub struct Registered {
    /// The record to upload (`registrationRecord`).
    pub upload: Vec<u8>,
    /// The export key: 64 bytes that only this password and this server's record give back
    /// (for keys the client derives, such as a vault password slot (ADR-016); the server never
    /// learns it). Wiped when dropped; the registration's own copy is wiped here.
    pub export_key: Zeroizing<Vec<u8>>,
    /// The server's public key, which the record binds.
    pub server_key: Vec<u8>,
}

impl Registration {
    /// Starts a registration of `password`, which must meet the password policy; returns the
    /// client state and the registration request.
    pub fn start(password: &str) -> Result<(Self, Vec<u8>), ClientError> {
        Password::check(password).map_err(ClientError::Password)?;
        let result = ClientRegistration::<Suite>::start(&mut OsRng, password.as_bytes())
            .map_err(|_| ClientError::Failed)?;
        let request = result.message.serialize().to_vec();
        Ok((
            Self {
                state: result.state,
            },
            request,
        ))
    }

    /// Finishes the registration with the server's registration response.
    pub fn finish(self, password: &str, response: &[u8]) -> Result<Registered, ClientError> {
        let response = RegistrationResponse::<Suite>::deserialize(response)
            .map_err(|_| ClientError::Malformed)?;
        let stretch = Stretch::default();
        let mut result = self
            .state
            .finish(
                &mut OsRng,
                password.as_bytes(),
                response,
                ClientRegistrationFinishParameters::new(Identifiers::default(), Some(&stretch)),
            )
            .map_err(|_| ClientError::Failed)?;
        let export_key = Zeroizing::new(result.export_key.to_vec());
        // opaque-ke's result does not wipe itself.
        result.export_key.as_mut_slice().zeroize();
        Ok(Registered {
            upload: result.message.serialize().to_vec(),
            export_key,
            server_key: result.server_s_pk.serialize().to_vec(),
        })
    }
}

/// The first half of a login: send [`Login::start`]'s request to the server
/// (`credentialRequest`), then finish with its credential response.
pub struct Login {
    state: ClientLogin<Suite>,
}

/// The result of [`Login::finish`].
#[non_exhaustive]
pub struct LoggedIn {
    /// The message that proves the password to the server (`credentialFinalization`).
    pub finalization: Vec<u8>,
    /// The key both sides now share (64 bytes); RsAuth issues its own session token instead.
    pub session_key: Zeroizing<Vec<u8>>,
    /// The export key, the same one the registration gave: the key of a vault password slot
    /// (ADR-016). Wiped when dropped; the login's own copy is wiped here.
    pub export_key: Zeroizing<Vec<u8>>,
    /// The server's public key, which a client may pin.
    pub server_key: Vec<u8>,
}

impl Login {
    /// Starts a login with `password`; returns the client state and the credential request.
    pub fn start(password: &str) -> Result<(Self, Vec<u8>), ClientError> {
        let result = ClientLogin::<Suite>::start(&mut OsRng, password.as_bytes())
            .map_err(|_| ClientError::Failed)?;
        let request = result.message.serialize().to_vec();
        Ok((
            Self {
                state: result.state,
            },
            request,
        ))
    }

    /// Finishes the login with the server's credential response: [`ClientError::Rejected`] when
    /// the password is wrong (the server learns it only from the missing finalization, or from
    /// a wrong one).
    pub fn finish(self, password: &str, response: &[u8]) -> Result<LoggedIn, ClientError> {
        let response = CredentialResponse::<Suite>::deserialize(response)
            .map_err(|_| ClientError::Malformed)?;
        let stretch = Stretch::default();
        let mut result = self
            .state
            .finish(
                &mut OsRng,
                password.as_bytes(),
                response,
                ClientLoginFinishParameters::new(None, Identifiers::default(), Some(&stretch)),
            )
            .map_err(|error| match error {
                opaque_ke::errors::ProtocolError::InvalidLoginError => ClientError::Rejected,
                _ => ClientError::Failed,
            })?;
        let session_key = Zeroizing::new(result.session_key.to_vec());
        let export_key = Zeroizing::new(result.export_key.to_vec());
        // opaque-ke's result does not wipe itself.
        result.session_key.as_mut_slice().zeroize();
        result.export_key.as_mut_slice().zeroize();
        Ok(LoggedIn {
            finalization: result.message.serialize().to_vec(),
            session_key,
            export_key,
            server_key: result.server_s_pk.serialize().to_vec(),
        })
    }
}
