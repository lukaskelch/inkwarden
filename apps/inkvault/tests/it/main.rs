//! The `inkvault` binary end to end: keys, every lock kind, wrong keys, rekeying, pipes, and no
//! partial files left behind.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_inkvault"))
}

/// A fresh, empty folder for one test.
fn dir(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join("inkvault-it").join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn run(args: &[&str]) -> Output {
    bin().args(args).output().unwrap()
}

fn ok(args: &[&str]) -> Output {
    let o = run(args);
    assert!(o.status.success(), "{args:?}: {}", String::from_utf8_lossy(&o.stderr));
    o
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

/// Files in `d` whose names mark them as unfinished temporary outputs.
fn leftovers(d: &Path) -> Vec<String> {
    std::fs::read_dir(d)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains("inkvault-tmp"))
        .collect()
}

#[test]
fn a_file_sealed_to_a_recipient_and_a_password_opens_with_either() {
    let d = dir("recipient_and_password");
    let id = d.join("me.key");
    let public = String::from_utf8(ok(&["keygen", "--out", s(&id)]).stdout).unwrap().trim().to_string();
    assert!(public.starts_with("inkvault-pub:"));
    let plain = d.join("report.pdf");
    std::fs::write(&plain, b"%PDF-1.7 pretend").unwrap();
    let pwfile = d.join("pw.txt");
    std::fs::write(&pwfile, "hunter2 is weak\n").unwrap();
    ok(&["encrypt", s(&plain), "--recipient", &public, "--password-file", s(&pwfile), "--strength", "interactive"]);
    let sealed = d.join("report.pdf.inkv");
    assert!(std::fs::read(&sealed).unwrap().starts_with(b"INKVAULT"));

    let by_id = d.join("by-id.pdf");
    ok(&["decrypt", s(&sealed), "-o", s(&by_id), "--identity", s(&id)]);
    assert_eq!(std::fs::read(&by_id).unwrap(), b"%PDF-1.7 pretend");

    let by_env = d.join("by-env.pdf");
    let o = bin()
        .args(["decrypt", s(&sealed), "-o", s(&by_env), "--password-env", "INKVAULT_TEST_PW"])
        .env("INKVAULT_TEST_PW", "hunter2 is weak")
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(std::fs::read(&by_env).unwrap(), b"%PDF-1.7 pretend");
}

#[test]
fn a_wrong_key_fails_and_leaves_no_output() {
    let d = dir("wrong_key");
    let plain = d.join("notes.txt");
    std::fs::write(&plain, b"meeting at noon").unwrap();
    let kf = d.join("k.key");
    ok(&["keyfile", "--out", s(&kf)]);
    ok(&["encrypt", s(&plain), "-o", s(&d.join("notes.inkv")), "--keyfile", s(&kf)]);
    let other = d.join("other.key");
    ok(&["keyfile", "--out", s(&other)]);
    let o = run(&["decrypt", s(&d.join("notes.inkv")), "-o", s(&d.join("out.txt")), "--keyfile", s(&other)]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("none of the given"));
    assert!(!d.join("out.txt").exists());
    assert!(leftovers(&d).is_empty(), "{:?}", leftovers(&d));
}

#[test]
fn a_damaged_vault_leaves_no_partial_plaintext() {
    let d = dir("damaged");
    let plain = d.join("big.bin");
    std::fs::write(&plain, vec![7u8; 300_000]).unwrap();
    let kf = d.join("k.key");
    ok(&["keyfile", "--out", s(&kf)]);
    ok(&["encrypt", s(&plain), "--keyfile", s(&kf)]);
    let sealed = d.join("big.bin.inkv");
    let mut bytes = std::fs::read(&sealed).unwrap();
    let last = bytes.len() - 10;
    bytes[last] ^= 0xff;
    std::fs::write(&sealed, &bytes).unwrap();
    let out = d.join("restored.bin");
    let o = run(&["decrypt", s(&sealed), "-o", s(&out), "--keyfile", s(&kf)]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("authentication"));
    assert!(!out.exists(), "the chunks before the damage must not be left behind");
    assert!(leftovers(&d).is_empty());
}

#[test]
fn passwords_on_the_command_line_are_refused() {
    let o = run(&["encrypt", "x", "--password", "secret"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("--password-file"));
}

#[test]
fn an_existing_output_is_kept_unless_forced() {
    let d = dir("force");
    let plain = d.join("a.txt");
    std::fs::write(&plain, b"a").unwrap();
    let kf = d.join("k.key");
    ok(&["keyfile", "--out", s(&kf)]);
    let target = d.join("a.txt.inkv");
    std::fs::write(&target, b"keep me").unwrap();
    assert_eq!(run(&["encrypt", s(&plain), "--keyfile", s(&kf)]).status.code(), Some(1));
    assert_eq!(std::fs::read(&target).unwrap(), b"keep me");
    ok(&["encrypt", s(&plain), "--keyfile", s(&kf), "--force"]);
    assert_ne!(std::fs::read(&target).unwrap(), b"keep me");
}

#[test]
fn rekey_moves_a_vault_from_a_password_to_a_key_file() {
    let d = dir("rekey");
    let plain = d.join("plan.md");
    std::fs::write(&plain, b"# plan").unwrap();
    let pw = d.join("pw");
    std::fs::write(&pw, "old password").unwrap();
    ok(&["encrypt", s(&plain), "--password-file", s(&pw), "--cipher", "aes256gcm"]);
    let sealed = d.join("plan.md.inkv");
    let kf = d.join("k.key");
    ok(&["keyfile", "--out", s(&kf)]);
    ok(&["rekey", s(&sealed), "--password-file", s(&pw), "--add-keyfile", s(&kf), "--remove", "kind:password"]);
    let json = String::from_utf8(ok(&["inspect", s(&sealed), "--json"]).stdout).unwrap();
    assert!(json.contains("\"keyfile\"") && !json.contains("\"password\""), "{json}");
    assert!(json.contains("aes256gcm"));
    assert_eq!(run(&["decrypt", s(&sealed), "-o", s(&d.join("x")), "--password-file", s(&pw)]).status.code(), Some(1));
    ok(&["decrypt", s(&sealed), "-o", s(&d.join("plan2.md")), "--keyfile", s(&kf)]);
    assert_eq!(std::fs::read(d.join("plan2.md")).unwrap(), b"# plan");
}

#[test]
fn encrypt_and_decrypt_work_as_a_pipe() {
    let d = dir("pipe");
    let kf = d.join("k.key");
    ok(&["keyfile", "--out", s(&kf)]);
    let mut enc = bin().args(["encrypt", "-", "--keyfile", s(&kf)]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    enc.stdin.take().unwrap().write_all(b"streamed secret").unwrap();
    let sealed = enc.wait_with_output().unwrap();
    assert!(sealed.status.success());
    let mut dec = bin().args(["decrypt", "-", "--keyfile", s(&kf)]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    dec.stdin.take().unwrap().write_all(&sealed.stdout).unwrap();
    let plain = dec.wait_with_output().unwrap();
    assert!(plain.status.success());
    assert_eq!(plain.stdout, b"streamed secret");
}

#[cfg(unix)]
#[test]
fn identity_files_are_private_to_their_owner() {
    use std::os::unix::fs::PermissionsExt as _;
    let d = dir("perms");
    let id = d.join("me.key");
    ok(&["keygen", "--out", s(&id)]);
    assert_eq!(std::fs::metadata(&id).unwrap().permissions().mode() & 0o077, 0);
}
