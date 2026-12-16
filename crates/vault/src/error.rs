//! What can go wrong opening or writing a vault.

use std::fmt;

/// An error from sealing, opening, inspecting or rekeying a vault.
///
/// The texts never contain a password, key or decrypted byte: they are safe to log and show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultError {
    /// The bytes don't start with the vault signature.
    NotAVault,
    /// A vault written by a newer format version.
    UnsupportedVersion(u8),
    /// A cipher id this build doesn't know.
    UnsupportedCipher(u8),
    /// The header can't be parsed (it was damaged or isn't a vault header).
    Malformed(String),
    /// No password, key file or identity given opens any of the file's key slots.
    NoMatchingKey,
    /// No password, key file or identity was given, and the file needs one.
    KeyRequired,
    /// The contents failed authentication: the file was changed or damaged after it was written.
    Tampered,
    /// The file ends before its last chunk: it was cut short.
    Truncated,
    /// A size or cost limit was exceeded (a hostile header asking for 100 GB of KDF memory, say).
    Limit(String),
    /// A password, key or recipient given by the caller isn't usable.
    InvalidKey(String),
    /// The request itself is invalid (no lock to seal with, removing every slot…).
    Invalid(String),
    /// No secure random source is available (the web build seals nothing).
    Random(String),
    /// Reading or writing a stream failed.
    Io(String),
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VaultError::NotAVault => f.write_str("not an inkwarden vault file (.inkv)"),
            VaultError::UnsupportedVersion(v) => write!(f, "vault format version {v} is newer than this build supports (1)"),
            VaultError::UnsupportedCipher(c) => write!(f, "vault cipher id {c} is not supported by this build"),
            VaultError::Malformed(why) => write!(f, "damaged vault header: {why}"),
            VaultError::NoMatchingKey => f.write_str("none of the given passwords, key files or identities opens this vault"),
            VaultError::KeyRequired => f.write_str("this vault is encrypted: a password, key file or identity is required"),
            VaultError::Tampered => f.write_str("the vault's contents failed authentication: the file was changed or damaged"),
            VaultError::Truncated => f.write_str("the vault file is truncated: its last chunk is missing"),
            VaultError::Limit(why) => write!(f, "vault limit exceeded: {why}"),
            VaultError::InvalidKey(why) => write!(f, "unusable key: {why}"),
            VaultError::Invalid(why) => f.write_str(why),
            VaultError::Random(why) => write!(f, "no secure random source: {why}"),
            VaultError::Io(why) => write!(f, "I/O error: {why}"),
        }
    }
}

impl std::error::Error for VaultError {}

impl From<std::io::Error> for VaultError {
    fn from(e: std::io::Error) -> Self {
        VaultError::Io(e.to_string())
    }
}

/// Shorthand for results in this crate.
pub type Result<T> = std::result::Result<T, VaultError>;
