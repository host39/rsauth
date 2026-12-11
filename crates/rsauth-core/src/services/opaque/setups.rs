//! [`Setups`]: the OPAQUE server setups sign-in answers with (ADR-011, ADR-017): the current
//! one (`AUTH_OPAQUE_SETUP`), under which every new record is made, and during a rotation the
//! previous one (`AUTH_OPAQUE_SETUP_PREVIOUS`), which answers only the records made under it.

use crate::config::{AuthConfig, OpaqueSetup};
use crate::entities::OpaqueRecord;
use crate::error::{AuthError, AuthResult};
use crate::ports::OpaqueServer;
use crate::values::base64;

/// One server setup with its public key (base64url), which every record made under it carries.
#[derive(Clone)]
pub(crate) struct Keyed {
    setup: OpaqueSetup,
    key: String,
}

impl Keyed {
    fn load(server: &dyn OpaqueServer, setup: &OpaqueSetup) -> AuthResult<Self> {
        Ok(Self {
            key: base64::encode(&server.public_key(setup.bytes())?),
            setup: setup.clone(),
        })
    }

    /// The serialized setup, for the OPAQUE port.
    pub(crate) fn bytes(&self) -> &[u8] {
        self.setup.bytes()
    }

    /// The server's public key (base64url).
    pub(crate) fn key(&self) -> &str {
        &self.key
    }
}

/// The setups of this server, read once at startup.
#[derive(Clone)]
pub(crate) struct Setups {
    suite: &'static str,
    current: Keyed,
    previous: Option<Keyed>,
}

impl Setups {
    /// Reads the setups of `config` through `server`: `None` while password sign-in is off (or
    /// no setup is given). Fails when a setup names another suite than the server runs
    /// (ADR-018), when it does not parse, or when the previous one has the current one's server
    /// key: records would then not tell which setup made them.
    pub(crate) fn load(server: &dyn OpaqueServer, config: &AuthConfig) -> AuthResult<Option<Self>> {
        let Some(current) = config.opaque_setup() else {
            return Ok(None);
        };
        if current.suite() != server.suite() {
            return Err(AuthError::internal(
                "rsauth.opaque.suite-mismatch AUTH_OPAQUE_SETUP",
                format!(
                    "the OPAQUE setup is for suite {}, the server runs {}",
                    current.suite(),
                    server.suite()
                ),
            ));
        }
        let current = Keyed::load(server, current)?;
        if let Some(previous) = config.opaque_previous()
            && previous.suite() != server.suite()
        {
            return Err(AuthError::internal(
                "rsauth.opaque.suite-mismatch AUTH_OPAQUE_SETUP_PREVIOUS",
                format!(
                    "the previous OPAQUE setup is for suite {}, the server runs {}",
                    previous.suite(),
                    server.suite()
                ),
            ));
        }
        let previous = match config.opaque_previous() {
            Some(previous) => Some(Keyed::load(server, previous).map_err(|_| {
                AuthError::internal(
                    "rsauth.opaque.setup-invalid AUTH_OPAQUE_SETUP_PREVIOUS",
                    "the previous OPAQUE setup does not parse",
                )
            })?),
            None => None,
        };
        if previous
            .as_ref()
            .is_some_and(|previous| previous.key == current.key)
        {
            return Err(AuthError::internal(
                "rsauth.opaque.setup-repeated AUTH_OPAQUE_SETUP_PREVIOUS",
                "the previous OPAQUE setup has the current one's server key",
            ));
        }
        Ok(Some(Self {
            suite: server.suite(),
            current,
            previous,
        }))
    }

    /// The setup every new record is made under.
    pub(crate) fn current(&self) -> &Keyed {
        &self.current
    }

    /// The setup before a rotation, while one is configured.
    pub(crate) fn previous(&self) -> Option<&Keyed> {
        self.previous.as_ref()
    }

    /// The protocol version and cipher suite of the records these setups answer.
    pub(crate) fn suite(&self) -> &'static str {
        self.suite
    }

    /// The server keys of records that sign-in accepts: the current one first.
    pub(crate) fn keys(&self) -> Vec<String> {
        std::iter::once(&self.current)
            .chain(self.previous.as_ref())
            .map(|keyed| keyed.key.clone())
            .collect()
    }

    /// The setup that made `record`; `None` (logged) for a record of another suite or of a
    /// setup this server no longer has, which sign-in then treats as missing.
    pub(crate) fn find(&self, record: &OpaqueRecord) -> Option<&Keyed> {
        if record.suite != self.suite {
            tracing::warn!(user_id = %record.user_id, suite = %record.suite, "rsauth.opaque.suite-unknown");
            return None;
        }
        let found = std::iter::once(&self.current)
            .chain(self.previous.as_ref())
            .find(|keyed| keyed.key == record.server_key);
        if found.is_none() {
            tracing::warn!(user_id = %record.user_id, "rsauth.opaque.setup-changed");
        }
        found
    }

    /// Whether `record` was made under the previous setup, so its owner should register again.
    pub(crate) fn outdated(&self, record: &OpaqueRecord) -> bool {
        record.suite == self.suite
            && self
                .previous
                .as_ref()
                .is_some_and(|previous| previous.key == record.server_key)
    }
}
