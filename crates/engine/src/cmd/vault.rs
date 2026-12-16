//! inkwarden vault commands (File › Info › Protect Document): seal the document's saves as an
//! encrypted `.inkv` file under any mix of passwords, key files and recipient keys; encrypt and
//! decrypt any file; make and load keys. The format is in docs/encryption.md; opening and saving
//! `.inkv` documents is in [`crate::vault`] and `file.open`/`file.save`.
//!
//! Secrets never land in results, macros or Repeat (see `Session::run`): results name keys by
//! fingerprint or id only.

use serde_json::{Value, json};
use wordcraft_vault::{Cipher, Identity, Lock, Recipient, Strength};
use zeroize::Zeroizing;

use crate::vault::{self as engine_vault, Protection, format};
use crate::{CmdError, CmdResult, CommandSpec, Session, p};

#[cfg(not(target_arch = "wasm32"))]
/// How large a file `vault.encryptFile` and `vault.decryptFile` read whole; the `inkvault` tool
/// streams files of any size.
const MAX_FILE: u64 = 1 << 30;

/// The lock parameters every sealing command takes.
macro_rules! lock_params {
    () => {
        r#""password"?: string (Argon2id), "strength"?: "interactive" (default) | "moderate" | "sensitive" (the password's cost: memory and time to try one), "keyfiles"?: [path] (any file of 16 bytes to 16 MB; vault.keyfile makes one), "recipients"?: ["inkvault-pub:…"] (public keys: only the matching identity opens it; vault.keygen makes one), "cipher"?: "xchacha20poly1305" (default) | "aes256gcm", "label"?: string (shown by vault.inspect)"#
    };
}

pub fn specs() -> Vec<CommandSpec> {
    vec![
        CommandSpec::new("vault.protect", "Protect with Vault Encryption", "File › Info › Protect Document", protect)
            .params(
                r#"{"password"?, "strength"?, "keyfiles"?, "recipients"?, "cipher"?, "label"? (as vault.encryptFile), "keep"?: bool (add to the locks the document has instead of replacing them)} — the locks saves as .inkv are sealed under; any one opens the file. Needs at least one lock. → {"protected": true, "cipher", "slots", "kinds"}"#,
            )
            .pure(),
        CommandSpec::new("vault.unprotect", "Remove Vault Encryption", "File › Info › Protect Document", unprotect)
            .params(r#"{} — the document no longer has vault locks; it can't be saved as .inkv until vault.protect sets new ones"#)
            .pure(),
        CommandSpec::new("vault.status", "Vault Encryption Status", "File › Info › Protect Document", |s, _| Ok(status(s)))
            .params(r#"{} → {"protected": bool, "cipher"?, "slots"?, "kinds"?, "loadedKeys": {"identities": [fingerprint], "keyfiles": [id]}}"#)
            .pure(),
        CommandSpec::new("vault.export", "Export Encrypted Copy", "File › Export", export)
            .params(
                r#"{"path": string (….inkv; the inner name gives the format: report.pdf.inkv is a PDF, notes.inkv a Word document), "markup"?: bool (as file.exportPdf), locks as vault.encryptFile (default: the document's vault locks)} — writes an encrypted copy; the document keeps its own file and locks"#,
            )
            .pure(),
        CommandSpec::new("vault.encryptFile", "Encrypt File", "File › Tools › Vault", encrypt_file)
            .params(concat!(
                r#"{"input": path (any file up to 1 GB), "output"?: path (default: input + ".inkv"), "#,
                lock_params!(),
                r#", "force"?: bool (replace an existing output)}"#
            ))
            .pure(),
        CommandSpec::new("vault.decryptFile", "Decrypt File", "File › Tools › Vault", decrypt_file)
            .params(
                r#"{"input": path (.inkv), "output"?: path (default: the name it was sealed under, beside the input), "password"?: string, "keyfiles"?: [path], "identities"?: [path] (identity files), "force"?: bool (replace an existing output)} — also tries the keys loaded with vault.addIdentity and vault.addKeyfile; the output is readable by its owner only"#,
            )
            .pure(),
        CommandSpec::new("vault.rekey", "Change Vault Locks", "File › Tools › Vault", rekey)
            .params(
                r#"{"input": path (.inkv), "output"?: path (default: replace the input), "password"?, "keyfiles"?, "identities"? (what opens it, as vault.decryptFile), "add"?: {locks as vault.encryptFile, without cipher}, "remove"?: ["3" | "kind:password" | "label:…" | "recipient:fingerprint"]} — changes who can open a vault without decrypting its contents to disk; at least one slot must stay"#,
            )
            .pure(),
        CommandSpec::new("vault.inspect", "Inspect Vault", "File › Tools › Vault", inspect)
            .params(r#"{"path": .inkv} → {"version", "cipher", "chunkSize", "slots": [{"index", "kind", "label"?, "detail"}]} — no key needed; contents stay encrypted"#)
            .pure(),
        CommandSpec::new("vault.keygen", "New Recipient Key", "File › Tools › Vault", keygen)
            .params(
                r#"{"identity": path (the secret identity file, written readable by its owner only), "public"?: path (also write the public key there), "load"?: bool (default true: open vaults sealed to it in this run), "force"?: bool} → {"recipient": "inkvault-pub:…" (give this to people who encrypt for you), "fingerprint"}"#,
            )
            .pure(),
        CommandSpec::new("vault.keyfile", "New Key File", "File › Tools › Vault", keyfile)
            .params(r#"{"path": string, "load"?: bool (default true), "force"?: bool} → {"id"} — 32 random bytes; keep it apart from the files it opens"#)
            .pure(),
        CommandSpec::new("vault.addIdentity", "Load Identity", "File › Tools › Vault", |_, v| {
            let id = read_identity(p::req_str(v, "path")?)?;
            Ok(json!({"fingerprint": engine_vault::add_identity(id), "loaded": engine_vault::loaded_keys()}))
        })
        .params(r#"{"path": identity file} — vaults sealed to it open without asking, until vault.forgetKeys or the app quits (kept in memory only)"#)
        .pure(),
        CommandSpec::new("vault.addKeyfile", "Load Key File", "File › Tools › Vault", |_, v| {
            let bytes = read_keyfile(p::req_str(v, "path")?)?;
            Ok(json!({"id": engine_vault::add_keyfile(bytes), "loaded": engine_vault::loaded_keys()}))
        })
        .params(r#"{"path": string} — vaults with a slot for it open without asking, until vault.forgetKeys or the app quits (kept in memory only)"#)
        .pure(),
        CommandSpec::new("vault.forgetKeys", "Forget Loaded Keys", "File › Tools › Vault", |_, _| Ok(json!({"forgotten": engine_vault::forget_keys()})))
            .params(r#"{} — zeroes and drops every identity and key file loaded in this run"#)
            .pure(),
        CommandSpec::new("vault.keys", "Loaded Keys", "File › Tools › Vault", |_, _| Ok(engine_vault::loaded_keys()))
            .params(r#"{} → {"identities": [fingerprint], "keyfiles": [id]} (never the keys)"#)
            .pure(),
        CommandSpec::new("vault.methods", "Encryption Methods", "File › Info › Protect Document", |_, _| Ok(methods()))
            .params(r#"{} → every way this build encrypts files: the vault's ciphers and locks, and the document formats that take a password of their own"#)
            .pure(),
    ]
}

/// The paths in `v[key]`: a string or an array of strings; also the singular `single`.
fn strings<'a>(v: &'a Value, key: &str, single: &str) -> Result<Vec<&'a str>, CmdError> {
    let mut out = Vec::new();
    for k in [key, single] {
        match v.get(k) {
            None | Some(Value::Null) => {}
            Some(Value::String(s)) => out.push(s.as_str()),
            Some(Value::Array(items)) => {
                for item in items {
                    out.push(item.as_str().ok_or_else(|| CmdError::Params(format!("`{k}` must be a string or a list of strings")))?);
                }
            }
            Some(_) => return Err(CmdError::Params(format!("`{k}` must be a string or a list of strings"))),
        }
    }
    Ok(out)
}

fn read_keyfile(path: &str) -> Result<Zeroizing<Vec<u8>>, CmdError> {
    let max = u64::try_from(format::MAX_KEYFILE).unwrap_or(u64::MAX);
    let bytes = Zeroizing::new(crate::io::read_file_capped(path, max, "key file").map_err(CmdError::Failed)?);
    if bytes.len() < format::MIN_KEYFILE {
        return Err(CmdError::Params(format!("{path}: a key file needs at least {} bytes", format::MIN_KEYFILE)));
    }
    Ok(bytes)
}

fn read_identity(path: &str) -> Result<Identity, CmdError> {
    let text = Zeroizing::new(crate::io::read_file_capped(path, 64 << 10, "identity file").map_err(CmdError::Failed)?);
    let text = std::str::from_utf8(&text).map_err(|_| CmdError::Params(format!("{path}: not an identity file")))?;
    Identity::parse(text).map_err(|e| CmdError::Params(format!("{path}: {e}")))
}

fn vault_err(e: format::VaultError) -> CmdError {
    match e {
        format::VaultError::Invalid(_) | format::VaultError::InvalidKey(_) => CmdError::Params(e.to_string()),
        other => CmdError::Failed(format!("vault: {other}")),
    }
}

/// The locks `v` describes (see `lock_params!`), possibly none.
fn locks_from(v: &Value) -> Result<Vec<Lock>, CmdError> {
    let strength = p::str(v, "strength").map(Strength::parse).transpose().map_err(vault_err)?.unwrap_or_default();
    let label = p::str(v, "label").unwrap_or("");
    let mut locks = Vec::new();
    match v.get("password") {
        None | Some(Value::Null) => {}
        Some(Value::String(pw)) if !pw.is_empty() => locks.push(Lock::password(pw).with_strength(strength)),
        Some(_) => return Err(CmdError::Params("`password` must be a non-empty string".into())),
    }
    for path in strings(v, "keyfiles", "keyfile")? {
        locks.push(Lock::keyfile(&read_keyfile(path)?));
    }
    for text in strings(v, "recipients", "recipient")? {
        locks.push(Lock::recipient(Recipient::parse(text).map_err(vault_err)?));
    }
    Ok(locks.into_iter().map(|l| l.with_label(label)).collect())
}

fn cipher_from(v: &Value) -> Result<Option<Cipher>, CmdError> {
    p::str(v, "cipher").map(Cipher::parse).transpose().map_err(vault_err)
}

#[cfg(not(target_arch = "wasm32"))]
/// A protection from `v`'s locks, or an error naming how to give one.
fn protection_from(v: &Value) -> Result<Protection, CmdError> {
    let locks = locks_from(v)?;
    if locks.is_empty() {
        return Err(CmdError::Params("give at least one lock: `password`, `keyfiles` or `recipients`".into()));
    }
    let cipher = cipher_from(v)?.unwrap_or_default();
    Ok(Protection { original_slots: locks.len(), locks, cipher })
}

fn status(s: &Session) -> Value {
    let mut j = s.vault.as_ref().map_or_else(|| json!({"protected": false}), Protection::to_json);
    j["loadedKeys"] = engine_vault::loaded_keys();
    j
}

fn protect(s: &mut Session, v: &Value) -> CmdResult {
    let mut fresh = locks_from(v)?;
    let cipher = cipher_from(v)?;
    let keep = p::bool(v, "keep") == Some(true);
    let (mut locks, old_cipher, original) = match (&s.vault, keep) {
        (Some(old), true) => (old.locks.clone(), old.cipher, old.original_slots),
        _ => (Vec::new(), Cipher::default(), 0),
    };
    locks.append(&mut fresh);
    if locks.is_empty() {
        return Err(CmdError::Params("give at least one lock: `password`, `keyfiles` or `recipients` (vault.unprotect removes the locks)".into()));
    }
    if locks.len() > format::MAX_SLOTS {
        return Err(CmdError::Params(format!("a vault has at most {} locks", format::MAX_SLOTS)));
    }
    // A plain copy of a document that is about to be encrypted must not stay on disk.
    if s.vault.is_none() {
        s.clear_recovery_before_password()?;
    }
    let original_slots = if keep { original.max(locks.len()) } else { locks.len() };
    s.vault = Some(Protection { locks, cipher: cipher.unwrap_or(old_cipher), original_slots });
    s.dirty = true;
    Ok(status(s))
}

fn unprotect(s: &mut Session, _: &Value) -> CmdResult {
    let was = s.vault.take().is_some();
    if was {
        s.dirty = true;
    }
    Ok(json!({"protected": false, "removed": was}))
}

#[cfg(not(target_arch = "wasm32"))]
/// Has `v` any lock parameter?
fn names_locks(v: &Value) -> bool {
    ["password", "keyfiles", "keyfile", "recipients", "recipient"].iter().any(|k| v.get(*k).is_some_and(|x| !x.is_null()))
}

#[cfg(not(target_arch = "wasm32"))]
fn export(s: &mut Session, v: &Value) -> CmdResult {
    let path = p::req_str(v, "path")?;
    if !engine_vault::is_vault_name(path) {
        return Err(CmdError::Params("`path` must end in .inkv (report.pdf.inkv, notes.docx.inkv)".into()));
    }
    let protection = if names_locks(v) {
        protection_from(v)?
    } else {
        s.vault
            .clone()
            .ok_or_else(|| CmdError::Params("give the copy's locks (`password`, `keyfiles`, `recipients`): the document has no vault locks".into()))?
    };
    let opts = super::file::export_options(s, v);
    let copy = super::insert::saved_copy(s);
    let password = s.password.as_ref().map(crate::io::Password::as_str);
    crate::io::save_path_sealed(std::path::Path::new(path), copy.as_ref().unwrap_or(&s.doc), password, &opts, None, &protection)
        .map_err(CmdError::Failed)?;
    let mut j = protection.to_json();
    j["path"] = json!(path);
    j["inner"] = json!(engine_vault::inner_name(path));
    Ok(j)
}

#[cfg(not(target_arch = "wasm32"))]
/// The unlocks `v` names, with the loaded keys after them. The identities and key files are
/// returned to keep them alive while the unlocks borrow them.
struct Credentials {
    identities: Vec<Identity>,
    keyfiles: Vec<Zeroizing<Vec<u8>>>,
    password: Option<Zeroizing<String>>,
}

#[cfg(not(target_arch = "wasm32"))]
impl Credentials {
    fn from(v: &Value) -> Result<Credentials, CmdError> {
        let mut identities = strings(v, "identities", "identity")?.into_iter().map(read_identity).collect::<Result<Vec<_>, _>>()?;
        let mut keyfiles = strings(v, "keyfiles", "keyfile")?.into_iter().map(read_keyfile).collect::<Result<Vec<_>, _>>()?;
        let (loaded_ids, loaded_files) = engine_vault::loaded();
        identities.extend(loaded_ids);
        keyfiles.extend(loaded_files);
        let password = p::str(v, "password").filter(|pw| !pw.is_empty()).map(|pw| Zeroizing::new(pw.to_string()));
        Ok(Credentials { identities, keyfiles, password })
    }

    fn unlocks(&self) -> Vec<wordcraft_vault::Unlock<'_>> {
        let mut out: Vec<wordcraft_vault::Unlock<'_>> = self.identities.iter().map(wordcraft_vault::Unlock::Identity).collect();
        out.extend(self.keyfiles.iter().map(|k| wordcraft_vault::Unlock::Keyfile(k)));
        out.extend(self.password.iter().map(|pw| wordcraft_vault::Unlock::Password(pw)));
        out
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn encrypt_file(_: &mut Session, v: &Value) -> CmdResult {
    let input = p::req_str(v, "input")?;
    let output = p::str(v, "output").map_or_else(|| format!("{input}.{}", format::EXTENSION), str::to_string);
    if output == input {
        return Err(CmdError::Params("`output` must differ from `input`".into()));
    }
    let protection = protection_from(v)?;
    let force = p::bool(v, "force") == Some(true);
    // Allowed first, so a refusal never says whether a file outside the roots exists.
    crate::file_access::check_write(&output).map_err(CmdError::Failed)?;
    if !force && std::fs::symlink_metadata(&output).is_ok() {
        return Err(CmdError::Failed(format!("{output} exists; pass \"force\": true to replace it")));
    }
    let plain = Zeroizing::new(crate::io::read_file_capped(input, MAX_FILE, "file").map_err(CmdError::Failed)?);
    let name = std::path::Path::new(input).file_name().map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    let sealed = engine_vault::seal(&name, &plain, &protection).map_err(CmdError::Failed)?;
    crate::io::write_file(&output, &sealed).map_err(CmdError::Failed)?;
    let mut j = protection.to_json();
    j["input"] = json!(input);
    j["output"] = json!(output);
    Ok(j)
}

#[cfg(not(target_arch = "wasm32"))]
fn decrypt_file(_: &mut Session, v: &Value) -> CmdResult {
    let input = p::req_str(v, "input")?;
    let bytes = crate::io::read_file_capped(input, MAX_FILE.saturating_add(1 << 20), "vault").map_err(CmdError::Failed)?;
    let creds = Credentials::from(v)?;
    let unlocks = creds.unlocks();
    if unlocks.is_empty() {
        return Err(CmdError::Params(
            "give what opens it: `password`, `keyfiles` or `identities` (or load keys with vault.addIdentity, vault.addKeyfile)".into(),
        ));
    }
    let opened = format::open(&bytes, &unlocks).map_err(vault_err)?;
    let output = match p::str(v, "output") {
        Some(o) => o.to_string(),
        None => default_output(input, opened.metadata.name.as_deref()),
    };
    if output == input {
        return Err(CmdError::Params("`output` must differ from `input`".into()));
    }
    engine_vault::write_private(&output, &opened.data, p::bool(v, "force") == Some(true)).map_err(CmdError::Failed)?;
    Ok(json!({"input": input, "output": output, "bytes": opened.data.len(), "name": opened.metadata.name}))
}

#[cfg(not(target_arch = "wasm32"))]
/// Where a decrypted file goes by default: the base name it was sealed under, beside the vault;
/// else the vault's name without `.inkv`.
fn default_output(input: &str, sealed_name: Option<&str>) -> String {
    let dir = std::path::Path::new(input).parent().unwrap_or_else(|| std::path::Path::new(""));
    let fallback = || {
        let stem = input.strip_suffix(".inkv").or_else(|| input.strip_suffix(".INKV")).unwrap_or(input);
        if stem == input { format!("{input}.out") } else { stem.to_string() }
    };
    // Only a plain file name: a name stored in the vault never picks another directory.
    match sealed_name.filter(|n| !n.is_empty() && *n != "." && *n != ".." && !n.contains(['/', '\\', '\0'])) {
        Some(name) => dir.join(name).to_string_lossy().into_owned(),
        None => fallback(),
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn rekey(_: &mut Session, v: &Value) -> CmdResult {
    let input = p::req_str(v, "input")?;
    let output = p::str(v, "output").unwrap_or(input);
    let bytes = crate::io::read_file_capped(input, MAX_FILE.saturating_add(1 << 20), "vault").map_err(CmdError::Failed)?;
    let creds = Credentials::from(v)?;
    let add = match v.get("add").filter(|a| !a.is_null()) {
        Some(a) if a.is_object() => locks_from(a)?,
        Some(_) => return Err(CmdError::Params("`add` must be an object of locks, as vault.encryptFile takes".into())),
        None => Vec::new(),
    };
    let remove = strings(v, "remove", "removeSlot")?.into_iter().map(format::SlotFilter::parse).collect::<Result<Vec<_>, _>>().map_err(vault_err)?;
    if add.is_empty() && remove.is_empty() {
        return Err(CmdError::Params("nothing to change: give `add` or `remove`".into()));
    }
    let out = format::rekey(&bytes, &creds.unlocks(), &add, &remove).map_err(vault_err)?;
    crate::io::write_file(output, &out).map_err(CmdError::Failed)?;
    let mut j = format::inspect(&out).map_err(vault_err)?.to_json();
    j["output"] = json!(output);
    Ok(j)
}

fn inspect(_: &mut Session, v: &Value) -> CmdResult {
    let path = p::req_str(v, "path")?;
    // The header and key slots are all inspect reads; they fit in the first few MB.
    let head = crate::io::read_file_head(path, (format::MAX_SLOTS_JSON as u64) + 64).map_err(CmdError::Failed)?;
    Ok(format::inspect(&head).map_err(vault_err)?.to_json())
}

#[cfg(not(target_arch = "wasm32"))]
fn keygen(_: &mut Session, v: &Value) -> CmdResult {
    let path = p::req_str(v, "identity")?;
    let force = p::bool(v, "force") == Some(true);
    let id = Identity::generate().map_err(vault_err)?;
    let recipient = id.recipient();
    if let Some(public) = p::str(v, "public") {
        if public == path {
            return Err(CmdError::Params("`public` must differ from `identity`".into()));
        }
        crate::file_access::check_write(public).map_err(CmdError::Failed)?;
        if !force && std::fs::symlink_metadata(public).is_ok() {
            return Err(CmdError::Failed(format!("{public} exists; pass \"force\": true to replace it")));
        }
    }
    engine_vault::write_private(path, id.to_file_text().as_bytes(), force).map_err(CmdError::Failed)?;
    if let Some(public) = p::str(v, "public") {
        crate::io::write_file(public, format!("{}\n", recipient.to_text()).as_bytes()).map_err(CmdError::Failed)?;
    }
    let fingerprint = recipient.fingerprint();
    if p::bool(v, "load") != Some(false) {
        engine_vault::add_identity(id);
    }
    Ok(json!({"identity": path, "recipient": recipient.to_text(), "fingerprint": fingerprint}))
}

#[cfg(not(target_arch = "wasm32"))]
fn keyfile(_: &mut Session, v: &Value) -> CmdResult {
    let path = p::req_str(v, "path")?;
    let text = format::generate_keyfile().map_err(vault_err)?;
    engine_vault::write_private(path, text.as_bytes(), p::bool(v, "force") == Some(true)).map_err(CmdError::Failed)?;
    let bytes = Zeroizing::new(text.as_bytes().to_vec());
    let id = format::keyfile_id(&bytes);
    if p::bool(v, "load") != Some(false) {
        engine_vault::add_keyfile(bytes);
    }
    Ok(json!({"path": path, "id": id}))
}

/// Commands that write files by path are desktop-only; on the web the browser saves files.
#[cfg(target_arch = "wasm32")]
fn web_only(_: &mut Session, _: &Value) -> CmdResult {
    Err(CmdError::Failed("this works on files by path: use the desktop app or inkvault".into()))
}
#[cfg(target_arch = "wasm32")]
use web_only as export;
#[cfg(target_arch = "wasm32")]
use web_only as encrypt_file;
#[cfg(target_arch = "wasm32")]
use web_only as decrypt_file;
#[cfg(target_arch = "wasm32")]
use web_only as rekey;
#[cfg(target_arch = "wasm32")]
use web_only as keygen;
#[cfg(target_arch = "wasm32")]
use web_only as keyfile;

/// Every way to encrypt: the vault, and the document formats that carry a password of their own.
fn methods() -> Value {
    let mut j = format::methods();
    j["vault"] = json!({"extension": format::EXTENSION, "commands": ["vault.protect", "vault.export", "vault.encryptFile", "vault.decryptFile", "vault.rekey"], "tool": "inkvault"});
    j["documentPasswords"] = json!([
        {"formats": ["docx", "docm", "dotx", "dotm"], "scheme": "Office agile encryption (AES-256, SHA-512)", "command": "file.encrypt"},
        {"formats": ["odt", "ott"], "scheme": "OpenDocument encryption (AES-256-CBC, PBKDF2)", "command": "file.encrypt"},
    ]);
    j
}
