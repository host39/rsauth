//! `VaultError`: every failure of the client library. Messages are for people; none carries a
//! secret.

/// What went wrong. New variants may appear in any release.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum VaultError {
    /// A value has the wrong shape (base64url, length, parameters out of range).
    #[error("{0}")]
    Invalid(String),

    /// The passphrase is shorter than the minimum.
    #[error("The passphrase must have at least {0} characters.")]
    WeakPassphrase(usize),

    /// The typed recovery key has a typo (its checksum does not match).
    #[error("The recovery key has a typo. Check it and try again.")]
    RecoveryTypo,

    /// The secret does not open the slot: a wrong passphrase, recovery key, or security key.
    #[error("That does not unlock the encryption key.")]
    WrongSecret,

    /// The header's seal or verifier does not match the data key: the server changed, dropped,
    /// or rolled back slots, or serves another key.
    #[error(
        "The encryption keys on the server were changed without the key. Stop syncing and check the account."
    )]
    Seal,

    /// The header is older than one this client already saw (a lower epoch): a server serving
    /// an old, genuinely sealed copy, perhaps from before a rotation.
    #[error(
        "The server sent an older copy of the encryption keys. Stop syncing and check the account."
    )]
    Rollback,

    /// A slot uses a scheme other than `rsauth/v1`.
    #[error("Unknown key slot scheme {0}.")]
    UnknownScheme(String),

    /// The vault header uses a scheme other than `rsauth/v1` (a newer client made it, or the
    /// server changed it).
    #[error("Unknown vault scheme {0}. Update the app.")]
    UnknownVaultScheme(String),

    /// Encrypted data names an algorithm this library does not know (its first byte).
    #[error("Unknown encryption algorithm {0}. Update the app.")]
    UnknownAlgorithm(u8),

    /// The header has no slot with the requested id.
    #[error("The key slot does not exist.")]
    MissingSlot,

    /// A ciphertext does not open: damaged, changed, or made for another purpose or key.
    #[error("The encrypted data is damaged or belongs to another key.")]
    Damaged,

    /// A password slot does not open with the export key of the account's password: the
    /// password was changed or reset since the slot was wrapped (ADR-016). Unlock with another
    /// slot, then replace the password slot with one made from the current export key.
    #[error(
        "The password slot was made with an earlier password. Unlock with another key, then update the password slot."
    )]
    StalePassword,

    /// The browser or authenticator returned no WebAuthn PRF result (ADR-012): it cannot make a
    /// security key slot, or did not evaluate the slot's salt.
    #[error(
        "This security key or passkey cannot unlock the encryption key: it has no PRF support. Try another key."
    )]
    NoPrf,
}

impl VaultError {
    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        Self::Invalid(message.into())
    }
}
