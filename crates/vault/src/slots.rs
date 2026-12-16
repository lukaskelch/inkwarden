//! Key slots: each wraps the vault's random content key under one way of opening it — a password
//! (Argon2id), a key file (HKDF-SHA256) or an X25519 recipient key (ephemeral ECDH + HKDF-SHA256).
//! Any one slot opens the whole file; slots can be added and removed without re-encrypting it.

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::cipher::{Cipher, Keyed};
use crate::error::{Result, VaultError};
use crate::keys::{Identity, Recipient};

/// Largest Argon2 memory cost (KiB) a vault may ask for when it is opened: 2 GiB.
pub const MAX_M_KIB: u32 = 2 << 20;
/// Smallest Argon2 memory cost (KiB) a password slot is sealed with: 8 MiB.
pub const MIN_M_KIB: u32 = 8 << 10;
/// Largest Argon2 time cost accepted when opening.
pub const MAX_T: u32 = 16;
/// Largest Argon2 parallelism accepted when opening.
pub const MAX_P: u32 = 16;

/// How hard a password slot is to brute-force (Argon2id memory and passes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Strength {
    /// 64 MiB, 3 passes: well under a second on a laptop. The default.
    #[default]
    Interactive,
    /// 256 MiB, 3 passes.
    Moderate,
    /// 1 GiB, 4 passes: for long-term archives; seconds to open.
    Sensitive,
    /// Explicit Argon2id costs: memory in KiB (at least 8 MiB), passes, lanes.
    Custom {
        /// Memory cost in KiB.
        m_kib: u32,
        /// Passes.
        t: u32,
        /// Lanes.
        p: u32,
    },
}

impl Strength {
    /// Parse `interactive`, `moderate` or `sensitive`.
    pub fn parse(name: &str) -> Result<Strength> {
        match name.to_ascii_lowercase().as_str() {
            "interactive" => Ok(Strength::Interactive),
            "moderate" => Ok(Strength::Moderate),
            "sensitive" => Ok(Strength::Sensitive),
            _ => Err(VaultError::Invalid(format!("unknown password strength `{name}` (use interactive, moderate or sensitive)"))),
        }
    }

    /// `(m_kib, t, p)`.
    pub fn costs(self) -> (u32, u32, u32) {
        match self {
            Strength::Interactive => (64 << 10, 3, 1),
            Strength::Moderate => (256 << 10, 3, 1),
            Strength::Sensitive => (1 << 20, 4, 1),
            Strength::Custom { m_kib, t, p } => (m_kib, t, p),
        }
    }
}

/// One way to seal a vault: what a new key slot is made from.
#[derive(Clone)]
pub enum Lock {
    /// A password, stretched with Argon2id.
    Password {
        /// The password.
        password: Zeroizing<String>,
        /// Argon2id costs.
        strength: Strength,
        /// Optional visible label ("office", "backup"…), stored unencrypted.
        label: Option<String>,
    },
    /// A key file's whole contents.
    Keyfile {
        /// The key file's bytes.
        bytes: Zeroizing<Vec<u8>>,
        /// Optional visible label.
        label: Option<String>,
    },
    /// An X25519 recipient public key.
    Recipient {
        /// The recipient.
        recipient: Recipient,
        /// Optional visible label.
        label: Option<String>,
    },
}

impl Lock {
    /// A password lock with the default strength.
    pub fn password(password: &str) -> Lock {
        Lock::Password { password: Zeroizing::new(password.to_string()), strength: Strength::default(), label: None }
    }

    /// A key-file lock.
    pub fn keyfile(bytes: &[u8]) -> Lock {
        Lock::Keyfile { bytes: Zeroizing::new(bytes.to_vec()), label: None }
    }

    /// A recipient lock.
    pub fn recipient(recipient: Recipient) -> Lock {
        Lock::Recipient { recipient, label: None }
    }

    /// The same lock with a password strength (no effect on other kinds).
    #[must_use]
    pub fn with_strength(mut self, new: Strength) -> Lock {
        if let Lock::Password { strength, .. } = &mut self {
            *strength = new;
        }
        self
    }

    /// The same lock with a visible label.
    #[must_use]
    pub fn with_label(mut self, text: &str) -> Lock {
        let text = (!text.is_empty()).then(|| text.to_string());
        match &mut self {
            Lock::Password { label, .. } | Lock::Keyfile { label, .. } | Lock::Recipient { label, .. } => *label = text,
        }
        self
    }
}

impl std::fmt::Debug for Lock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Lock::Password { strength, .. } => write!(f, "Lock::Password({strength:?})"),
            Lock::Keyfile { bytes, .. } => write!(f, "Lock::Keyfile({})", crate::keys::keyfile_id(bytes)),
            Lock::Recipient { recipient, .. } => write!(f, "Lock::Recipient({})", recipient.fingerprint()),
        }
    }
}

/// A credential that may open a vault.
#[derive(Clone, Copy)]
pub enum Unlock<'a> {
    /// A password.
    Password(&'a str),
    /// A key file's contents.
    Keyfile(&'a [u8]),
    /// An identity (secret key).
    Identity(&'a Identity),
}

impl std::fmt::Debug for Unlock<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Unlock::Password(_) => f.write_str("Unlock::Password(…)"),
            Unlock::Keyfile(b) => write!(f, "Unlock::Keyfile({})", crate::keys::keyfile_id(b)),
            Unlock::Identity(id) => write!(f, "Unlock::{id:?}"),
        }
    }
}

/// A slot as stored in the header's JSON.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub(crate) enum Slot {
    Password {
        kdf: String,
        m: u32,
        t: u32,
        p: u32,
        salt: String,
        nonce: String,
        key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
    },
    Keyfile {
        id: String,
        salt: String,
        nonce: String,
        key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
    },
    X25519 {
        recipient: String,
        epk: String,
        nonce: String,
        key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
    },
}

impl Slot {
    pub(crate) fn label(&self) -> Option<&str> {
        match self {
            Slot::Password { label, .. } | Slot::Keyfile { label, .. } | Slot::X25519 { label, .. } => label.as_deref(),
        }
    }

    /// What `inspect` shows besides the kind: never a secret.
    pub(crate) fn detail(&self) -> String {
        match self {
            Slot::Password { kdf, m, t, p, .. } => format!("{kdf}, {} MiB, {t} passes, {p} lanes", m >> 10),
            Slot::Keyfile { id, .. } => format!("key file {id}"),
            Slot::X25519 { recipient, .. } => format!("recipient {recipient}"),
        }
    }
}

/// The additional data a slot's wrapped key is bound to: the vault's fixed header and the kind.
fn slot_aad(fixed: &[u8], kind: &str) -> Vec<u8> {
    let mut aad = fixed.to_vec();
    aad.push(0);
    aad.extend_from_slice(kind.as_bytes());
    aad
}

fn argon2(password: &str, salt: &[u8], m: u32, t: u32, p: u32) -> Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(m, t, p, Some(32)).map_err(|e| VaultError::Invalid(format!("Argon2 parameters: {e}")))?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, &mut out[..])
        .map_err(|e| VaultError::Invalid(format!("Argon2: {e}")))?;
    Ok(out)
}

fn hkdf(salt: &[u8], ikm: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    // 32 bytes is far below HKDF-SHA256's 8160-byte limit, so `expand` cannot fail.
    let _ = Hkdf::<Sha256>::new(Some(salt), ikm).expand(info, &mut out[..]);
    out
}

fn keyfile_kek(salt: &[u8], bytes: &[u8]) -> Zeroizing<[u8; 32]> {
    hkdf(salt, bytes, b"inkvault v1 keyfile kek")
}

fn x25519_kek(shared: &[u8; 32], epk: &[u8; 32], rpk: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(epk);
    salt[32..].copy_from_slice(rpk);
    hkdf(&salt, shared, b"inkvault v1 x25519 kek")
}

fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

fn unb64(text: &str, what: &str) -> Result<Vec<u8>> {
    STANDARD.decode(text).map_err(|_| VaultError::Malformed(format!("slot {what} is not base64")))
}

fn wrap(cipher: Cipher, kek: &[u8; 32], dek: &[u8; 32], aad: &[u8]) -> Result<(String, String)> {
    let mut nonce = vec![0u8; cipher.nonce_len()];
    crate::random::fill(&mut nonce)?;
    let wrapped = Keyed::new(cipher, kek).seal(&nonce, dek, aad)?;
    Ok((b64(&nonce), b64(&wrapped)))
}

fn unwrap(cipher: Cipher, kek: &[u8; 32], nonce: &str, key: &str, aad: &[u8]) -> Result<Option<Zeroizing<[u8; 32]>>> {
    let nonce = unb64(nonce, "nonce")?;
    if nonce.len() != cipher.nonce_len() {
        return Err(VaultError::Malformed("slot nonce has the wrong length".into()));
    }
    let Some(plain) = Keyed::new(cipher, kek).open(&nonce, &unb64(key, "key")?, aad) else {
        return Ok(None);
    };
    let plain = Zeroizing::new(plain);
    if plain.len() != 32 {
        return Err(VaultError::Malformed("wrapped content key has the wrong length".into()));
    }
    let mut dek = Zeroizing::new([0u8; 32]);
    dek.copy_from_slice(&plain);
    Ok(Some(dek))
}

/// Make the slot for `lock`, wrapping `dek`.
pub(crate) fn seal(lock: &Lock, cipher: Cipher, fixed: &[u8], dek: &[u8; 32]) -> Result<Slot> {
    match lock {
        Lock::Password { password, strength, label } => {
            if password.is_empty() {
                return Err(VaultError::InvalidKey("the password is empty".into()));
            }
            let (m, t, p) = strength.costs();
            if !(MIN_M_KIB..=MAX_M_KIB).contains(&m) || !(1..=MAX_T).contains(&t) || !(1..=MAX_P).contains(&p) {
                return Err(VaultError::Invalid(format!(
                    "password strength out of range: memory {}–{} MiB, 1–{MAX_T} passes, 1–{MAX_P} lanes",
                    MIN_M_KIB >> 10,
                    MAX_M_KIB >> 10
                )));
            }
            let salt = crate::random::bytes::<16>()?;
            let kek = argon2(password, &salt, m, t, p)?;
            let (nonce, key) = wrap(cipher, &kek, dek, &slot_aad(fixed, "password"))?;
            Ok(Slot::Password { kdf: "argon2id".into(), m, t, p, salt: b64(&salt), nonce, key, label: label.clone() })
        }
        Lock::Keyfile { bytes, label } => {
            crate::keys::check_keyfile(bytes)?;
            let salt = crate::random::bytes::<32>()?;
            let kek = keyfile_kek(&salt, bytes);
            let (nonce, key) = wrap(cipher, &kek, dek, &slot_aad(fixed, "keyfile"))?;
            Ok(Slot::Keyfile { id: crate::keys::keyfile_id(bytes), salt: b64(&salt), nonce, key, label: label.clone() })
        }
        Lock::Recipient { recipient, label } => {
            let ephemeral = StaticSecret::from(*Zeroizing::new(crate::random::bytes::<32>()?));
            let epk = PublicKey::from(&ephemeral);
            let shared = ephemeral.diffie_hellman(&recipient.0);
            if !shared.was_contributory() {
                return Err(VaultError::InvalidKey("the recipient key is a low-order point".into()));
            }
            let kek = x25519_kek(shared.as_bytes(), epk.as_bytes(), recipient.as_bytes());
            let (nonce, key) = wrap(cipher, &kek, dek, &slot_aad(fixed, "x25519"))?;
            Ok(Slot::X25519 { recipient: recipient.fingerprint(), epk: b64(epk.as_bytes()), nonce, key, label: label.clone() })
        }
    }
}

/// How many password slots one open may try with Argon2: each try costs the slot's memory and
/// time, so a hostile file with many slots can't make opening take minutes.
const MAX_PASSWORD_TRIES: usize = 16;

/// Find the content key: try each credential against the slots it can open. Identities and key
/// files go first, matched by fingerprint and id; passwords last, as they are costly.
pub(crate) fn open(slots: &[Slot], cipher: Cipher, fixed: &[u8], unlocks: &[Unlock<'_>]) -> Result<Zeroizing<[u8; 32]>> {
    if unlocks.is_empty() {
        return Err(VaultError::KeyRequired);
    }
    for unlock in unlocks {
        match unlock {
            Unlock::Identity(id) => {
                let rpk = id.recipient();
                let fp = rpk.fingerprint();
                for slot in slots {
                    let Slot::X25519 { recipient, epk, nonce, key, .. } = slot else { continue };
                    if *recipient != fp {
                        continue;
                    }
                    let epk: [u8; 32] = unb64(epk, "epk")?.try_into().map_err(|_| VaultError::Malformed("slot epk has the wrong length".into()))?;
                    let shared = id.0.diffie_hellman(&PublicKey::from(epk));
                    if !shared.was_contributory() {
                        continue;
                    }
                    let kek = x25519_kek(shared.as_bytes(), &epk, rpk.as_bytes());
                    if let Some(dek) = unwrap(cipher, &kek, nonce, key, &slot_aad(fixed, "x25519"))? {
                        return Ok(dek);
                    }
                }
            }
            Unlock::Keyfile(bytes) => {
                let wanted = crate::keys::keyfile_id(bytes);
                for slot in slots {
                    let Slot::Keyfile { id, salt, nonce, key, .. } = slot else { continue };
                    if *id != wanted {
                        continue;
                    }
                    let kek = keyfile_kek(&unb64(salt, "salt")?, bytes);
                    if let Some(dek) = unwrap(cipher, &kek, nonce, key, &slot_aad(fixed, "keyfile"))? {
                        return Ok(dek);
                    }
                }
            }
            Unlock::Password(_) => {}
        }
    }
    let mut tries = 0;
    for unlock in unlocks {
        let Unlock::Password(password) = unlock else { continue };
        for slot in slots {
            let Slot::Password { kdf, m, t, p, salt, nonce, key, .. } = slot else { continue };
            if kdf != "argon2id" {
                continue;
            }
            if *m > MAX_M_KIB || *t > MAX_T || *p > MAX_P {
                return Err(VaultError::Limit(format!("a password slot asks for {} MiB and {t} passes", m >> 10)));
            }
            tries += 1;
            if tries > MAX_PASSWORD_TRIES {
                return Err(VaultError::Limit(format!("more than {MAX_PASSWORD_TRIES} password tries")));
            }
            let kek = argon2(password, &unb64(salt, "salt")?, *m, *t, *p)?;
            if let Some(dek) = unwrap(cipher, &kek, nonce, key, &slot_aad(fixed, "password"))? {
                return Ok(dek);
            }
        }
    }
    Err(VaultError::NoMatchingKey)
}

/// Parse the header's slot list. Unknown kinds (a newer version's) are kept as raw JSON so a
/// rekey preserves them; they never open the file here.
pub(crate) fn parse(values: &[Value]) -> (Vec<Slot>, Vec<Option<Slot>>) {
    let typed: Vec<Option<Slot>> = values.iter().map(|v| serde_json::from_value::<Slot>(v.clone()).ok()).collect();
    (typed.iter().flatten().cloned().collect(), typed)
}
