//! inkwarden vault in the engine: open `.inkv` files as documents, save documents into them, and
//! the keys this run opens them with. The `vault.*` commands are in [`crate::cmd::vault`]; the
//! format is the `wordcraft-vault` crate (docs/encryption.md).
//!
//! A vault's contents keep their own format: `report.docx.inkv` holds a Word document and
//! `report.pdf.inkv` a PDF. A document opened from a vault is saved back into one with the
//! credential that opened it, and never leaves a plain recovery copy on disk while it is open.

use std::sync::{Mutex, MutexGuard, PoisonError};

use serde_json::{Value, json};
use wordcraft_doc::Document;
use wordcraft_vault::{Cipher, Identity, Lock, Metadata, SealOptions, Unlock, VaultError};
use zeroize::Zeroizing;

pub use wordcraft_vault as format;

/// How the active document's saves to a `.inkv` file are sealed: set when it is opened from a
/// vault (with the credential that opened it) or by `vault.protect`.
#[derive(Clone, Debug)]
pub struct Protection {
    /// The locks each save seals with; any one opens the file.
    pub locks: Vec<Lock>,
    /// The content cipher.
    pub cipher: Cipher,
    /// Key slots the vault had when it was opened: when the save seals with fewer (others'
    /// recipient keys can't be recovered from a vault), the save says so.
    pub original_slots: usize,
}

impl Protection {
    /// The lock kinds, for results (`password`, `keyfile`, `x25519`).
    pub fn kinds(&self) -> Vec<&'static str> {
        self.locks
            .iter()
            .map(|l| match l {
                Lock::Password { .. } => "password",
                Lock::Keyfile { .. } => "keyfile",
                Lock::Recipient { .. } => "x25519",
            })
            .collect()
    }

    /// A summary for command results.
    pub fn to_json(&self) -> Value {
        json!({"protected": true, "cipher": self.cipher.name(), "slots": self.locks.len(), "kinds": self.kinds()})
    }
}

/// Identities and key files loaded for this run (`vault.addIdentity`, `vault.addKeyfile`), in
/// memory only and zeroed when forgotten. Opening a vault tries them before asking for a password.
struct Keyring {
    identities: Vec<Identity>,
    keyfiles: Vec<Zeroizing<Vec<u8>>>,
}

static KEYRING: Mutex<Keyring> = Mutex::new(Keyring { identities: Vec::new(), keyfiles: Vec::new() });

fn keyring() -> MutexGuard<'static, Keyring> {
    KEYRING.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Load an identity for this run; returns its fingerprint.
pub fn add_identity(id: Identity) -> String {
    let fp = id.recipient().fingerprint();
    let mut ring = keyring();
    if !ring.identities.iter().any(|known| known.recipient() == id.recipient()) {
        ring.identities.push(id);
    }
    fp
}

/// Load a key file for this run; returns its id.
pub fn add_keyfile(bytes: Zeroizing<Vec<u8>>) -> String {
    let id = format::keyfile_id(&bytes);
    let mut ring = keyring();
    if !ring.keyfiles.iter().any(|known| format::keyfile_id(known) == id) {
        ring.keyfiles.push(bytes);
    }
    id
}

/// Forget every loaded identity and key file; returns how many there were.
pub fn forget_keys() -> usize {
    let mut ring = keyring();
    let n = ring.identities.len() + ring.keyfiles.len();
    ring.identities.clear();
    ring.keyfiles.clear();
    n
}

/// Copies of the loaded identities and key files (zeroed when dropped), to open with.
pub fn loaded() -> (Vec<Identity>, Vec<Zeroizing<Vec<u8>>>) {
    let ring = keyring();
    (ring.identities.clone(), ring.keyfiles.clone())
}

/// The loaded keys' fingerprints and ids (never the keys).
pub fn loaded_keys() -> Value {
    let ring = keyring();
    json!({
        "identities": ring.identities.iter().map(|i| i.recipient().fingerprint()).collect::<Vec<_>>(),
        "keyfiles": ring.keyfiles.iter().map(|k| format::keyfile_id(k)).collect::<Vec<_>>(),
    })
}

/// Is this file name a vault's (`.inkv`)?
pub fn is_vault_name(name: &str) -> bool {
    name.to_ascii_lowercase().ends_with(".inkv")
}

/// The name a vault's contents are read and written as: `report.pdf.inkv` → `report.pdf`. A vault
/// named without an inner extension (`notes.inkv`) holds a Word document.
pub fn inner_name(outer: &str) -> String {
    let stem = if is_vault_name(outer) { &outer[..outer.len() - ".inkv".len()] } else { outer };
    let base = stem.rsplit(['/', '\\']).next().unwrap_or(stem);
    if base.contains('.') && !base.ends_with('.') { stem.to_string() } else { format!("{stem}.docx") }
}

/// A vault error as an open error: no key and a wrong key read as the password errors the
/// app already prompts on ([`crate::io::needs_password`], [`crate::io::wrong_password`]).
fn open_error(e: VaultError) -> String {
    match e {
        VaultError::KeyRequired => format!("vault: {}", wordcraft_docx::PASSWORD_REQUIRED),
        VaultError::NoMatchingKey => format!("vault: {}", wordcraft_docx::WRONG_PASSWORD),
        other => format!("vault: {other}"),
    }
}

/// A vault's decrypted contents, the name to read them as, and how to seal them again.
pub struct OpenedVault {
    /// The contents; zeroed when dropped.
    pub plain: Zeroizing<Vec<u8>>,
    /// The name the contents were sealed under, else [`inner_name`] of the vault's.
    pub inner_name: String,
    /// The credential that opened it, to seal saves with.
    pub protection: Protection,
}

/// Open the vault `bytes` (named `name`) with the loaded identities and key files, then
/// `password`. Without a credential that fits, the error is the app's password error.
///
/// # Errors
/// No or a wrong credential, a damaged or tampered vault.
pub fn open_vault(name: &str, bytes: &[u8], password: Option<&str>) -> Result<OpenedVault, String> {
    let info = format::inspect(bytes).map_err(open_error)?;
    let (identities, keyfiles) = loaded();
    let mut attempts: Vec<(Unlock<'_>, Lock)> = Vec::new();
    attempts.extend(identities.iter().map(|id| (Unlock::Identity(id), Lock::recipient(id.recipient()))));
    attempts.extend(keyfiles.iter().map(|k| (Unlock::Keyfile(k), Lock::keyfile(k))));
    if let Some(pw) = password.filter(|p| !p.is_empty()) {
        attempts.push((Unlock::Password(pw), Lock::password(pw)));
    }
    for (unlock, lock) in attempts {
        match format::open(bytes, &[unlock]) {
            Ok(opened) => {
                let inner = opened.metadata.name.clone().filter(|n| n.contains('.')).unwrap_or_else(|| inner_name(name));
                let protection = Protection { locks: vec![lock], cipher: info.cipher, original_slots: info.slots.len() };
                return Ok(OpenedVault { plain: opened.data, inner_name: inner, protection });
            }
            Err(VaultError::NoMatchingKey) => {}
            Err(e) => return Err(open_error(e)),
        }
    }
    let has_password_slot = info.slots.iter().any(|s| s.kind == "password");
    if password.is_none() && has_password_slot {
        return Err(open_error(VaultError::KeyRequired));
    }
    if !has_password_slot {
        return Err(format!(
            "vault: {name} is sealed to a recipient key or key file, and none loaded opens it: load the identity or key file first (vault.addIdentity, vault.addKeyfile)"
        ));
    }
    Err(open_error(VaultError::NoMatchingKey))
}

/// Read a document from `bytes`, decrypting it first if it is a vault. Also says whether the
/// document itself was password-protected (an encrypted Word file inside a vault, say) and, for
/// a vault, how to seal it again.
///
/// # Errors
/// As [`open_vault`] and [`crate::io::open_bytes_in`].
pub fn open_document_bytes(
    name: &str,
    bytes: &[u8],
    password: Option<&str>,
    region: &wordcraft_geom::Region,
) -> Result<(Document, bool, Option<Protection>), String> {
    if !format::is_vault(bytes) {
        let (doc, encrypted) = crate::io::open_bytes_in(name, bytes, password, region)?;
        return Ok((doc, encrypted, None));
    }
    let opened = open_vault(name, bytes, password)?;
    if format::is_vault(&opened.plain) {
        return Err(format!("vault: {name} holds another vault; open the inner one with inkvault first"));
    }
    let (doc, encrypted) = crate::io::open_bytes_in(&opened.inner_name, &opened.plain, password, region)?;
    Ok((doc, encrypted, Some(opened.protection)))
}

/// [`open_document_bytes`] for the file at `path`: read whole when it is a vault (by name or by its
/// first bytes), else opened as [`crate::io::open_path_in`] opens it (HTML with its pictures…).
///
/// # Errors
/// As [`open_document_bytes`], and a file that can't be read.
#[cfg(not(target_arch = "wasm32"))]
pub fn open_document_path(
    path: &std::path::Path,
    password: Option<&str>,
    region: &wordcraft_geom::Region,
) -> Result<(Document, bool, Option<Protection>), String> {
    let name = path.to_string_lossy();
    let sealed = is_vault_name(&name) || crate::io::read_file_head(&name, 8).is_ok_and(|head| format::is_vault(&head));
    if !sealed {
        let (doc, encrypted) = crate::io::open_path_in(path, password, region)?;
        return Ok((doc, encrypted, None));
    }
    let bytes = crate::io::read_document(path)?;
    open_document_bytes(&name, &bytes, password, region)
}

/// Seal `bytes` (a file named `inner_name`) under `protection`.
///
/// # Errors
/// No lock, an unusable lock, or (on the web) no random source.
pub fn seal(inner_name: &str, bytes: &[u8], protection: &Protection) -> Result<Vec<u8>, String> {
    let options = SealOptions { cipher: protection.cipher, ..SealOptions::default() };
    format::seal(bytes, &Metadata::named(inner_name), &protection.locks, &options).map_err(|e| format!("vault: {e}"))
}

/// Write `bytes` to `path` readable by its owner only (0600 on unix), as a secret key or a
/// decrypted file: into a private temporary file beside it, then renamed over `path`. An existing
/// file is replaced only with `overwrite`.
///
/// # Errors
/// Outside the writable roots, an existing file without `overwrite`, or a failed write.
#[cfg(not(target_arch = "wasm32"))]
pub fn write_private(path: &str, bytes: &[u8], overwrite: bool) -> Result<(), String> {
    use std::io::Write;
    crate::file_access::check_write(path)?;
    let target = std::path::Path::new(path);
    if !overwrite && std::fs::symlink_metadata(target).is_ok() {
        return Err(format!("{path} exists; pass \"force\": true to replace it"));
    }
    let dir = target.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or_else(|| std::path::Path::new("."));
    let name = target.file_name().ok_or_else(|| format!("{path}: not a file name"))?.to_string_lossy();
    let mut tag = [0u8; 8];
    getrandom::fill(&mut tag).map_err(|e| format!("{path}: {e}"))?;
    let tmp = dir.join(format!(".{name}.{}.inkvault-tmp", tag.iter().map(|b| format!("{b:02x}")).collect::<String>()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let written = options.open(&tmp).and_then(|mut f| {
        f.write_all(bytes)?;
        f.sync_all()
    });
    let renamed = written.and_then(|()| std::fs::rename(&tmp, target));
    if let Err(e) = renamed {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("{path}: {e}"));
    }
    Ok(())
}

/// The save result's note when a save seals with fewer slots than the vault had.
pub fn fewer_slots_warning(p: &Protection) -> Option<String> {
    (p.locks.len() < p.original_slots).then(|| {
        format!(
            "saved with {} of the vault's {} key slots: the others (other people's keys, key files you didn't load) can't be recreated from the file; add them again with vault.protect",
            p.locks.len(),
            p.original_slots
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_inner_name_keeps_the_sealed_format() {
        assert_eq!(inner_name("/tmp/report.pdf.inkv"), "/tmp/report.pdf");
        assert_eq!(inner_name("C:\\x\\notes.INKV"), "C:\\x\\notes.docx");
        assert_eq!(inner_name("dir.v2/plain.inkv"), "dir.v2/plain.docx");
    }
}
