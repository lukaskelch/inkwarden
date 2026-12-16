//! inkwarden vaults through the commands: a document saved as `.inkv` is encrypted on disk and
//! opens again only with one of its locks; files of any kind encrypt and decrypt; locks change
//! without decrypting. Every test owns its directory; keys are generated per test.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};
use wordcraft_doc::Document;
use wordcraft_engine::{Session, io};

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!("wordcraft-vault-test-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn path(&self, name: &str) -> String {
        self.0.join(name).to_string_lossy().into_owned()
    }
    fn names(&self) -> Vec<String> {
        let mut names: Vec<_> = std::fs::read_dir(&self.0).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const SECRET: &str = "Synthetic confidential memo";

fn written(text: &str) -> Session {
    Session::new(Document::from_text(text))
}

fn run(s: &mut Session, id: &str, v: Value) -> Value {
    s.run(id, &v).unwrap_or_else(|e| panic!("{id}: {e}"))
}

fn err(s: &mut Session, id: &str, v: Value) -> String {
    s.run(id, &v).map(|ok| panic!("{id} should fail, gave {ok}")).unwrap_err().to_string()
}

fn body(s: &Session) -> String {
    s.doc.body.iter().filter_map(|b| b.as_para()).map(|p| p.text.as_str()).collect::<Vec<_>>().join("\n")
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn a_document_saved_as_a_vault_is_encrypted_and_reopens_only_with_its_password() {
    let t = Scratch::new();
    let path = t.path("memo.docx.inkv");
    let mut s = written(SECRET);
    // No locks yet: refused, nothing written.
    let refused = err(&mut s, "file.save", json!({"path": path}));
    assert!(refused.contains("vault.protect"), "{refused}");
    assert!(t.names().is_empty());

    run(&mut s, "vault.protect", json!({"password": "synthetic pass phrase", "strength": "interactive"}));
    let saved = run(&mut s, "file.save", json!({"path": path}));
    assert_eq!(saved["encrypted"], true);
    assert_eq!(saved["vault"]["kinds"], json!(["password"]));
    assert!(!s.dirty, "a vault holding a Word document is the document's own file");
    let bytes = std::fs::read(&path).unwrap();
    assert!(bytes.starts_with(b"INKVAULT"));
    assert!(!contains(&bytes, SECRET.as_bytes()) && !contains(&bytes, b"synthetic pass phrase"));

    let mut other = written("");
    let none = err(&mut other, "file.open", json!({"path": path}));
    assert!(io::needs_password(&none), "{none}");
    let wrong = err(&mut other, "file.open", json!({"path": path, "password": "not it"}));
    assert!(io::wrong_password(&wrong), "{wrong}");
    let opened = run(&mut other, "file.open", json!({"path": path, "password": "synthetic pass phrase"}));
    assert_eq!(opened["vault"]["protected"], true);
    assert_eq!(body(&other), SECRET);

    // Saved again with the credential that opened it, after an edit.
    run(&mut other, "text.insert", json!({"text": "Edited. "}));
    run(&mut other, "file.save", json!({}));
    let mut third = written("");
    run(&mut third, "file.open", json!({"path": path, "password": "synthetic pass phrase"}));
    assert!(body(&third).contains("Edited.") && body(&third).contains(SECRET));
}

#[test]
fn a_vault_keeps_its_inner_format() {
    let t = Scratch::new();
    let path = t.path("notes.odt.inkv");
    let mut s = written(SECRET);
    run(&mut s, "vault.protect", json!({"password": "inner format"}));
    run(&mut s, "file.save", json!({"path": path}));
    let plain = t.path("plain.odt");
    run(&mut s, "vault.decryptFile", json!({"input": path, "output": plain, "password": "inner format"}));
    let doc = io::open_bytes("plain.odt", &std::fs::read(&plain).unwrap()).unwrap();
    assert!(doc.body.iter().filter_map(|b| b.as_para()).any(|p| p.text == SECRET), "an OpenDocument file inside");
}

#[test]
fn a_document_can_be_sealed_to_a_recipient_key_and_opened_with_the_loaded_identity() {
    let t = Scratch::new();
    let identity = t.path("me.identity");
    let mut s = written(SECRET);
    let key = run(&mut s, "vault.keygen", json!({"identity": identity, "public": t.path("me.pub"), "load": false}));
    let recipient = key["recipient"].as_str().unwrap().to_string();
    assert!(recipient.starts_with("inkvault-pub:"));
    assert!(!std::fs::read_to_string(t.path("me.pub")).unwrap().contains("SECRET"), "the public file holds no secret");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&identity).unwrap().permissions().mode() & 0o077, 0, "the identity is private");
    }

    let path = t.path("for-me.inkv");
    run(&mut s, "vault.protect", json!({"recipients": [recipient], "label": "my laptop"}));
    run(&mut s, "file.save", json!({"path": path}));

    // Opened with the identity loaded; the error before says how.
    let mut other = written("");
    let before = run(&mut other, "vault.inspect", json!({"path": path}));
    assert_eq!(before["slots"][0]["kind"], "x25519");
    let fingerprint = key["fingerprint"].as_str().unwrap();
    let missing = err(&mut other, "file.open", json!({"path": path}));
    assert!(missing.contains("vault.addIdentity"), "{missing}");
    assert_eq!(run(&mut other, "vault.addIdentity", json!({"path": identity}))["fingerprint"], fingerprint);
    run(&mut other, "file.open", json!({"path": path}));
    assert_eq!(body(&other), SECRET);
    // Its loaded identity is listed by fingerprint, never as the key.
    let keys = run(&mut other, "vault.keys", json!({}));
    assert!(keys["identities"].as_array().unwrap().iter().any(|f| f == fingerprint));
    assert!(!keys.to_string().contains("SECRET-KEY"));
}

#[test]
fn any_file_encrypts_with_several_locks_and_decrypts_with_any_one() {
    let t = Scratch::new();
    let input = t.path("photo.raw");
    let data: Vec<u8> = (0..200_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8).collect();
    std::fs::write(&input, &data).unwrap();
    let mut s = written("");
    let keyfile = t.path("door.key");
    run(&mut s, "vault.keyfile", json!({"path": keyfile, "load": false}));
    let sealed = run(&mut s, "vault.encryptFile", json!({"input": input, "password": "file pass", "keyfiles": [keyfile], "cipher": "aes256gcm"}));
    let output = sealed["output"].as_str().unwrap().to_string();
    assert_eq!(output, format!("{input}.inkv"));
    assert_eq!(sealed["cipher"], "aes256gcm");
    let again = err(&mut s, "vault.encryptFile", json!({"input": input, "password": "file pass"}));
    assert!(again.contains("force"), "an existing output is not replaced: {again}");

    // The key file alone opens it; the output goes beside it under the sealed name.
    std::fs::remove_file(&input).unwrap();
    let opened = run(&mut s, "vault.decryptFile", json!({"input": output, "keyfiles": [keyfile]}));
    assert_eq!(opened["output"], input);
    assert_eq!(std::fs::read(&input).unwrap(), data);
    // The password alone does too; a wrong one writes nothing.
    let by_password = t.path("by-password.raw");
    run(&mut s, "vault.decryptFile", json!({"input": output, "output": by_password, "password": "file pass"}));
    assert_eq!(std::fs::read(&by_password).unwrap(), data);
    let names = t.names();
    let wrong = err(&mut s, "vault.decryptFile", json!({"input": output, "output": t.path("wrong.raw"), "password": "nope"}));
    assert!(wrong.contains("key"), "{wrong}");
    assert_eq!(t.names(), names, "no output or temporary file is left behind");
}

#[test]
fn a_damaged_vault_is_refused_without_writing_plaintext() {
    let t = Scratch::new();
    let input = t.path("letter.txt");
    std::fs::write(&input, SECRET.repeat(1000)).unwrap();
    let mut s = written("");
    let output = run(&mut s, "vault.encryptFile", json!({"input": input, "password": "intact"}))["output"].as_str().unwrap().to_string();
    let mut bytes = std::fs::read(&output).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    std::fs::write(&output, &bytes).unwrap();
    let names = t.names();
    let tampered = err(&mut s, "vault.decryptFile", json!({"input": output, "output": t.path("out.txt"), "password": "intact"}));
    assert!(tampered.contains("vault"), "{tampered}");
    assert_eq!(t.names(), names);
    let opened = err(&mut s, "file.open", json!({"path": output, "password": "intact"}));
    assert!(!io::wrong_password(&opened), "damage is not reported as a wrong password: {opened}");
}

#[test]
fn rekey_changes_who_can_open_a_vault() {
    let t = Scratch::new();
    let input = t.path("plan.txt");
    std::fs::write(&input, SECRET).unwrap();
    let mut s = written("");
    let vault = run(&mut s, "vault.encryptFile", json!({"input": input, "password": "old pass"}))["output"].as_str().unwrap().to_string();
    let keyfile = t.path("new.key");
    run(&mut s, "vault.keyfile", json!({"path": keyfile, "load": false}));
    let changed =
        run(&mut s, "vault.rekey", json!({"input": vault, "password": "old pass", "add": {"keyfiles": [keyfile]}, "remove": ["kind:password"]}));
    assert_eq!(changed["slots"].as_array().unwrap().len(), 1);
    assert_eq!(changed["slots"][0]["kind"], "keyfile");
    let old = err(&mut s, "vault.decryptFile", json!({"input": vault, "output": t.path("a.txt"), "password": "old pass"}));
    assert!(old.contains("key"), "{old}");
    run(&mut s, "vault.decryptFile", json!({"input": vault, "output": t.path("b.txt"), "keyfiles": [keyfile]}));
    assert_eq!(std::fs::read_to_string(t.path("b.txt")).unwrap(), SECRET);
}

#[test]
fn an_encrypted_copy_leaves_the_document_and_its_file_alone() {
    let t = Scratch::new();
    let own = t.path("draft.docx");
    let mut s = written(SECRET);
    run(&mut s, "file.save", json!({"path": own}));
    run(&mut s, "text.insert", json!({"text": "Unsaved. "}));
    let copy = t.path("draft.pdf.inkv");
    let exported = run(&mut s, "vault.export", json!({"path": copy, "password": "copy pass"}));
    assert_eq!(exported["inner"], t.path("draft.pdf"));
    assert!(s.dirty && s.vault.is_none(), "the document keeps its changes and has no locks");
    assert_eq!(s.path.as_deref().map(|p| p.to_string_lossy().into_owned()), Some(own));
    run(&mut s, "vault.decryptFile", json!({"input": copy, "password": "copy pass"}));
    assert!(std::fs::read(t.path("draft.pdf")).unwrap().starts_with(b"%PDF"));
}

#[test]
fn the_methods_list_every_way_to_encrypt() {
    let mut s = written("");
    let m = run(&mut s, "vault.methods", json!({}));
    assert!(m["ciphers"].as_array().unwrap().len() >= 2);
    let kinds: Vec<&str> = m["locks"].as_array().unwrap().iter().filter_map(|l| l["kind"].as_str()).collect();
    assert!(kinds.contains(&"password") && kinds.contains(&"keyfile") && kinds.contains(&"x25519"));
    assert!(m["documentPasswords"].as_array().unwrap().iter().all(|d| d["command"] == "file.encrypt"));
}
