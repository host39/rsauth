//! The cipher suite: ristretto255 for the OPRF and 3DH, SHA-512, and Argon2id key stretching.

use argon2::{Algorithm, Argon2, Params, Version};
use opaque_ke::errors::InternalError;
use opaque_ke::generic_array::{ArrayLength, GenericArray};
use opaque_ke::ksf::Ksf;
use opaque_ke::{CipherSuite, Ristretto255, TripleDh};

/// The name records made with this suite carry (`auth.opaque_credentials.suite`). A later
/// suite, such as a hybrid post-quantum one, gets a new name and runs beside this one.
pub const SUITE: &str = "opaque-v1";

/// Argon2id iterations of the key stretching (RFC 9106, the second recommended option).
const ITERATIONS: u32 = 3;
/// Argon2id memory of the key stretching, in KiB (64 MiB).
const MEMORY: u32 = 1 << 16;
/// Argon2id lanes of the key stretching.
const LANES: u32 = 4;
/// The salt of the key stretching: zeros, as RFC 9807 and `@serenity-kit/opaque` use, since the
/// OPRF output it stretches is already unique to the account and the server.
const SALT: [u8; 16] = [0; 16];

/// OPAQUE-3DH with ristretto255, SHA-512, and Argon2id.
pub(crate) struct Suite;

impl CipherSuite for Suite {
    type OprfCs = Ristretto255;
    type KeyExchange = TripleDh<Ristretto255, sha2_legacy::Sha512>;
    type Ksf = Stretch;
}

/// Argon2id with the suite's parameters; it runs on the client only.
pub(crate) struct Stretch(Argon2<'static>);

impl Default for Stretch {
    fn default() -> Self {
        // The constants are valid Argon2 parameters (checked by the tests).
        let params = Params::new(MEMORY, ITERATIONS, LANES, None).unwrap_or_default();
        Self(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
    }
}

impl Ksf for Stretch {
    fn hash<L: ArrayLength<u8>>(
        &self,
        input: GenericArray<u8, L>,
    ) -> Result<GenericArray<u8, L>, InternalError> {
        let mut output = GenericArray::default();
        self.0
            .hash_password_into(&input, &SALT, &mut output)
            .map_err(|_| InternalError::KsfError)?;
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_stretch_parameters_are_valid() {
        let params = Params::new(MEMORY, ITERATIONS, LANES, None).expect("valid");
        assert_eq!(params.m_cost(), 65_536);
        assert_eq!(params.t_cost(), 3);
        assert_eq!(params.p_cost(), 4);
    }
}
