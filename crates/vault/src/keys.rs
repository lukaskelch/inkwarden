//! Recipient keys (X25519 public keys), identities (their secret halves) and key files, with
//! their text forms.
//!
//! A recipient is shared freely: `inkvault-pub:` followed by base64url (no padding) of the 32-byte
//! public key and a 4-byte checksum, so a mistyped or truncated key is refused instead of
//! sealing a file nobody can open. An identity file holds the secret key in the same form after
//! `INKVAULT-SECRET-KEY:`, with `#` comment lines (the matching public key among them).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::error::{Result, VaultError};

/// Text prefix of a recipient (public key).
pub const RECIPIENT_PREFIX: &str = "inkvault-pub:";
/// Text prefix of the secret-key line in an identity file.
pub const IDENTITY_PREFIX: &str = "INKVAULT-SECRET-KEY:";
/// Text prefix of a generated key file.
pub const KEYFILE_PREFIX: &str = "INKVAULT-KEYFILE:";
/// Largest key file read (a key file may be any file; this bounds the hash input).
pub const MAX_KEYFILE: usize = 16 << 20;
/// Smallest key file accepted: fewer bytes than this can't carry a 128-bit key.
pub const MIN_KEYFILE: usize = 16;

/// The 4-byte checksum appended to an encoded key.
fn checksum(tag: &str, key: &[u8; 32]) -> [u8; 4] {
    let digest = Sha256::new().chain_update(tag.as_bytes()).chain_update(key).finalize();
    let mut out = [0u8; 4];
    out.copy_from_slice(&digest[..4]);
    out
}

fn encode_key(tag: &str, key: &[u8; 32]) -> String {
    let mut raw = Zeroizing::new([0u8; 36]);
    raw[..32].copy_from_slice(key);
    raw[32..].copy_from_slice(&checksum(tag, key));
    URL_SAFE_NO_PAD.encode(&raw[..])
}

fn decode_key(tag: &str, text: &str, what: &str) -> Result<Zeroizing<[u8; 32]>> {
    let raw = Zeroizing::new(URL_SAFE_NO_PAD.decode(text.trim()).map_err(|_| VaultError::InvalidKey(format!("{what} is not valid base64url")))?);
    if raw.len() != 36 {
        return Err(VaultError::InvalidKey(format!("{what} has the wrong length")));
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&raw[..32]);
    if checksum(tag, &key)[..] != raw[32..] {
        return Err(VaultError::InvalidKey(format!("{what} checksum mismatch (mistyped or truncated?)")));
    }
    Ok(key)
}

/// Short hex fingerprint of a public key, stored in recipient slots so an identity finds its slot
/// without trying every one. It identifies the recipient to anyone holding the public key.
pub fn fingerprint(public: &[u8; 32]) -> String {
    let digest = Sha256::new().chain_update(b"inkvault-recipient-fingerprint").chain_update(public).finalize();
    digest[..8].iter().map(|b| format!("{b:02x}")).collect()
}

/// A recipient: the public key a vault can be sealed to.
#[derive(Clone, PartialEq, Eq)]
pub struct Recipient(pub(crate) PublicKey);

impl Recipient {
    /// Parse `inkvault-pub:…`.
    pub fn parse(text: &str) -> Result<Recipient> {
        let body = text
            .trim()
            .strip_prefix(RECIPIENT_PREFIX)
            .ok_or_else(|| VaultError::InvalidKey(format!("a recipient starts with `{RECIPIENT_PREFIX}`")))?;
        let key = decode_key(RECIPIENT_PREFIX, body, "recipient")?;
        Ok(Recipient(PublicKey::from(*key)))
    }

    /// The `inkvault-pub:…` text.
    pub fn to_text(&self) -> String {
        format!("{RECIPIENT_PREFIX}{}", encode_key(RECIPIENT_PREFIX, self.0.as_bytes()))
    }

    /// The raw public key.
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    /// See [`fingerprint`].
    pub fn fingerprint(&self) -> String {
        fingerprint(self.0.as_bytes())
    }
}

impl std::fmt::Debug for Recipient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_text())
    }
}

/// An identity: the secret key that opens vaults sealed to its [`Recipient`].
#[derive(Clone)]
pub struct Identity(pub(crate) StaticSecret);

impl Identity {
    /// A fresh identity from the system's secure random source.
    pub fn generate() -> Result<Identity> {
        let bytes = Zeroizing::new(crate::random::bytes::<32>()?);
        Ok(Identity(StaticSecret::from(*bytes)))
    }

    /// Parse an identity file: `#` comments and blank lines are skipped, and the first
    /// `INKVAULT-SECRET-KEY:` line is the key.
    pub fn parse(text: &str) -> Result<Identity> {
        let line = text
            .lines()
            .map(str::trim)
            .find(|l| l.starts_with(IDENTITY_PREFIX))
            .ok_or_else(|| VaultError::InvalidKey(format!("no `{IDENTITY_PREFIX}` line in the identity file")))?;
        let key = decode_key(IDENTITY_PREFIX, &line[IDENTITY_PREFIX.len()..], "identity")?;
        Ok(Identity(StaticSecret::from(*key)))
    }

    /// The identity file's text: a warning comment, the public key, then the secret line.
    pub fn to_file_text(&self) -> Zeroizing<String> {
        let secret = Zeroizing::new(encode_key(IDENTITY_PREFIX, self.0.as_bytes()));
        Zeroizing::new(format!(
            "# inkwarden vault identity (X25519 secret key). Keep this file private: anyone who has it\n\
             # can open every vault sealed to the public key below.\n\
             # public key: {}\n\
             {IDENTITY_PREFIX}{}\n",
            self.recipient().to_text(),
            secret.as_str()
        ))
    }

    /// The public key vaults are sealed to.
    pub fn recipient(&self) -> Recipient {
        Recipient(PublicKey::from(&self.0))
    }
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Identity({})", self.recipient().fingerprint())
    }
}

/// A fresh key file: `INKVAULT-KEYFILE:` and 32 random bytes in base64url, one line. Any other
/// file of at least [`MIN_KEYFILE`] bytes works as a key file too; its whole contents are the key.
pub fn generate_keyfile() -> Result<Zeroizing<String>> {
    let bytes = Zeroizing::new(crate::random::bytes::<32>()?);
    Ok(Zeroizing::new(format!("{KEYFILE_PREFIX}{}\n", URL_SAFE_NO_PAD.encode(&bytes[..]))))
}

/// Check a key file's size before it is used to seal or open.
pub(crate) fn check_keyfile(bytes: &[u8]) -> Result<()> {
    if bytes.len() < MIN_KEYFILE {
        return Err(VaultError::InvalidKey(format!("a key file needs at least {MIN_KEYFILE} bytes")));
    }
    if bytes.len() > MAX_KEYFILE {
        return Err(VaultError::InvalidKey(format!("a key file may have at most {} MB", MAX_KEYFILE >> 20)));
    }
    Ok(())
}

/// Short hex id of a key file, stored in its slot so the right key file is tried first.
pub fn keyfile_id(bytes: &[u8]) -> String {
    let digest = Sha256::new().chain_update(b"inkvault-keyfile-id").chain_update(bytes).finalize();
    digest[..8].iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mistyped_recipient_is_refused() {
        let id = Identity::generate().unwrap();
        let text = id.recipient().to_text();
        assert_eq!(Recipient::parse(&text).unwrap(), id.recipient());
        let mut chars: Vec<char> = text.chars().collect();
        let last = chars.len() - 3;
        chars[last] = if chars[last] == 'A' { 'B' } else { 'A' };
        let typo: String = chars.into_iter().collect();
        assert!(matches!(Recipient::parse(&typo), Err(VaultError::InvalidKey(_))));
    }

    #[test]
    fn an_identity_file_round_trips_to_the_same_recipient() {
        let id = Identity::generate().unwrap();
        let again = Identity::parse(&id.to_file_text()).unwrap();
        assert_eq!(again.recipient(), id.recipient());
    }
}
