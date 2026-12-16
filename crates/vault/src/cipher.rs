//! The two AEAD ciphers a vault can use, behind one small interface.

use aes_gcm::Aes256Gcm;
use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};

use crate::error::{Result, VaultError};

/// The authenticated cipher that encrypts a vault's contents and wraps its content key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Cipher {
    /// XChaCha20-Poly1305 (24-byte nonces): fast everywhere, constant-time in software. The default.
    #[default]
    XChaCha20Poly1305,
    /// AES-256-GCM (12-byte nonces): for policies that require AES.
    Aes256Gcm,
}

impl Cipher {
    /// Every cipher, in id order.
    pub const ALL: [Cipher; 2] = [Cipher::XChaCha20Poly1305, Cipher::Aes256Gcm];

    /// The id byte in the header.
    pub fn id(self) -> u8 {
        match self {
            Cipher::XChaCha20Poly1305 => 1,
            Cipher::Aes256Gcm => 2,
        }
    }

    /// The cipher with header id `id`.
    pub fn from_id(id: u8) -> Result<Cipher> {
        match id {
            1 => Ok(Cipher::XChaCha20Poly1305),
            2 => Ok(Cipher::Aes256Gcm),
            other => Err(VaultError::UnsupportedCipher(other)),
        }
    }

    /// The name used on command lines and in JSON.
    pub fn name(self) -> &'static str {
        match self {
            Cipher::XChaCha20Poly1305 => "xchacha20poly1305",
            Cipher::Aes256Gcm => "aes256gcm",
        }
    }

    /// Parse a name (case-insensitive; `-` and `_` ignored, so `AES-256-GCM` works).
    pub fn parse(name: &str) -> Result<Cipher> {
        let key: String = name.chars().filter(|c| *c != '-' && *c != '_').collect::<String>().to_ascii_lowercase();
        match key.as_str() {
            "xchacha20poly1305" | "xchacha" | "chacha" => Ok(Cipher::XChaCha20Poly1305),
            "aes256gcm" | "aes" | "aesgcm" => Ok(Cipher::Aes256Gcm),
            _ => Err(VaultError::Invalid(format!("unknown cipher `{name}` (use xchacha20poly1305 or aes256gcm)"))),
        }
    }

    /// Nonce length in bytes.
    pub fn nonce_len(self) -> usize {
        match self {
            Cipher::XChaCha20Poly1305 => 24,
            Cipher::Aes256Gcm => 12,
        }
    }
}

/// Authentication tag length of both ciphers.
pub(crate) const TAG_LEN: usize = 16;

/// A keyed cipher.
pub(crate) enum Keyed {
    X(Box<XChaCha20Poly1305>),
    A(Box<Aes256Gcm>),
}

impl Keyed {
    pub(crate) fn new(cipher: Cipher, key: &[u8; 32]) -> Keyed {
        // Both take any 32-byte key, so `new_from_slice` cannot fail here.
        match cipher {
            Cipher::XChaCha20Poly1305 => Keyed::X(Box::new(XChaCha20Poly1305::new(&(*key).into()))),
            Cipher::Aes256Gcm => Keyed::A(Box::new(Aes256Gcm::new(&(*key).into()))),
        }
    }

    pub(crate) fn seal(&self, nonce: &[u8], msg: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let payload = Payload { msg, aad };
        let out = match self {
            Keyed::X(c) => c.encrypt(nonce.try_into().map_err(|_| bad_nonce())?, payload),
            Keyed::A(c) => c.encrypt(nonce.try_into().map_err(|_| bad_nonce())?, payload),
        };
        out.map_err(|_| VaultError::Limit("message too long for the cipher".into()))
    }

    /// `None` when authentication fails (wrong key, or changed bytes).
    pub(crate) fn open(&self, nonce: &[u8], ct: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
        let payload = Payload { msg: ct, aad };
        match self {
            Keyed::X(c) => c.decrypt(nonce.try_into().ok()?, payload).ok(),
            Keyed::A(c) => c.decrypt(nonce.try_into().ok()?, payload).ok(),
        }
    }
}

fn bad_nonce() -> VaultError {
    VaultError::Malformed("nonce has the wrong length".into())
}
