//! `FakeOpaque`: a transparent stand-in for the OPAQUE server, so service tests run without
//! cryptography. It keeps the protocol's shape (fake records for unknown usernames, a proof
//! only the right password gives, malformed messages refused) and none of its security: the
//! "record" holds the password. Tests play the client with [`FakeOpaque::request`],
//! [`FakeOpaque::upload`], and [`FakeOpaque::finalization`].

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::error::{AuthError, AuthResult};
use crate::ports::OpaqueServer;

const RECORD: &[u8] = b"record:";
const FAKE: &[u8] = b"fake-record";

/// Counts the sign-ins it started, fake records included, and remembers the public key of the
/// setup each one answered with.
#[derive(Debug, Default)]
pub struct FakeOpaque {
    starts: AtomicUsize,
    keys: Mutex<Vec<Vec<u8>>>,
}

impl FakeOpaque {
    /// The suite records of the fake carry.
    pub const SUITE: &'static str = "fake-v1";

    /// A well-formed first message (credential or registration request).
    pub fn request() -> Vec<u8> {
        b"request".to_vec()
    }

    /// The registration upload a client makes for `password`.
    pub fn upload(password: &str) -> Vec<u8> {
        [RECORD, password.as_bytes()].concat()
    }

    /// The credential finalization a client sends for `password`.
    pub fn finalization(password: &str) -> Vec<u8> {
        password.as_bytes().to_vec()
    }

    /// A message no parser accepts.
    pub fn malformed() -> Vec<u8> {
        Vec::new()
    }

    /// How many sign-ins it started.
    pub fn starts(&self) -> usize {
        self.starts.load(Ordering::SeqCst)
    }

    /// The public keys of the setups its sign-ins answered with, in order.
    pub fn keys(&self) -> Vec<Vec<u8>> {
        self.keys
            .lock()
            .map(|keys| keys.clone())
            .unwrap_or_default()
    }
}

impl OpaqueServer for FakeOpaque {
    fn suite(&self) -> &'static str {
        Self::SUITE
    }

    fn public_key(&self, setup: &[u8]) -> AuthResult<Vec<u8>> {
        setup
            .get(..32)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| AuthError::internal("rsauth.opaque.setup-invalid", "short setup"))
    }

    fn register(
        &self,
        _setup: &[u8],
        request: &[u8],
        identifier: &[u8],
    ) -> AuthResult<Option<Vec<u8>>> {
        Ok((!request.is_empty()).then(|| identifier.to_vec()))
    }

    fn record(&self, upload: &[u8]) -> Option<Vec<u8>> {
        (upload.starts_with(RECORD) && upload.len() > RECORD.len()).then(|| upload.to_vec())
    }

    fn start(
        &self,
        setup: &[u8],
        record: Option<&[u8]>,
        request: &[u8],
        _identifier: &[u8],
    ) -> AuthResult<Option<(Vec<u8>, Vec<u8>)>> {
        if request.is_empty() {
            return Ok(None);
        }
        self.starts.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut keys) = self.keys.lock() {
            keys.push(self.public_key(setup)?);
        }
        let state = record.unwrap_or(FAKE).to_vec();
        Ok(Some((state, b"response".to_vec())))
    }

    fn finish(&self, state: &[u8], finalization: &[u8]) -> bool {
        state != FAKE && !finalization.is_empty() && state == Self::upload_bytes(finalization)
    }
}

impl FakeOpaque {
    fn upload_bytes(password: &[u8]) -> Vec<u8> {
        [RECORD, password].concat()
    }
}
