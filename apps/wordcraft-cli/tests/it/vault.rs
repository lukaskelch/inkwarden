//! Encrypted vaults from the command line: `convert` seals an `.inkv` output and every command that
//! opens a file opens one, with its password, identity or key file; `vault …` is the inkvault tool.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("wc-cli-vault-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn cli(args: &[&Path]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_wordcraft-cli")).args(args).env_remove("WORDCRAFT_PASSWORD").output().unwrap()
}

fn ok(run: &Output) -> String {
    assert!(run.status.success(), "status {:?}, stderr: {}", run.status, String::from_utf8_lossy(&run.stderr));
    String::from_utf8_lossy(&run.stdout).into_owned()
}

const SECRET: &str = "Synthetic confidential minutes";

#[test]
fn convert_seals_a_vault_that_opens_with_its_password_only() {
    let d = dir("password");
    let (input, out, pw) = (d.join("in.txt"), d.join("minutes.docx.inkv"), d.join("pw.txt"));
    std::fs::write(&input, SECRET).unwrap();
    std::fs::write(&pw, "synthetic vault pass\n").unwrap();
    ok(&cli(&[Path::new("convert"), &input, &out, Path::new("--seal-password-file"), &pw]));
    let bytes = std::fs::read(&out).unwrap();
    assert!(bytes.starts_with(b"INKVAULT"));
    assert!(!bytes.windows(SECRET.len()).any(|w| w == SECRET.as_bytes()), "the text is not readable in the file");

    let locked = cli(&[Path::new("text"), &out]);
    assert!(!locked.status.success() && String::from_utf8_lossy(&locked.stderr).contains("password"));
    assert!(ok(&cli(&[Path::new("text"), &out, Path::new("--password-file"), &pw])).contains(SECRET));

    // A converted copy of the vault is sealed again with the password that opened it.
    let copy = d.join("copy.odt.inkv");
    ok(&cli(&[Path::new("convert"), &out, &copy, Path::new("--password-file"), &pw]));
    assert!(ok(&cli(&[Path::new("text"), &copy, Path::new("--password-file"), &pw])).contains(SECRET));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_vault_sealed_to_a_recipient_opens_with_the_identity() {
    let d = dir("recipient");
    let (input, out, identity, public) = (d.join("in.txt"), d.join("for-you.inkv"), d.join("you.identity"), d.join("you.pub"));
    std::fs::write(&input, SECRET).unwrap();
    ok(&cli(&[Path::new("vault"), Path::new("keygen"), Path::new("--out"), &identity, Path::new("--public-out"), &public]));
    let recipient = std::fs::read_to_string(&public).unwrap();
    let recipient = recipient.lines().find(|l| l.starts_with("inkvault-pub:")).unwrap();
    ok(&cli(&[Path::new("convert"), &input, &out, Path::new("--seal-recipient"), Path::new(recipient)]));
    let without = cli(&[Path::new("text"), &out]);
    assert!(!without.status.success() && String::from_utf8_lossy(&without.stderr).contains("identity"));
    assert!(ok(&cli(&[Path::new("text"), &out, Path::new("--identity"), &identity])).contains(SECRET));
    // The tool decrypts it too.
    let plain = d.join("plain.docx");
    ok(&cli(&[Path::new("vault"), Path::new("decrypt"), &out, Path::new("-o"), &plain, Path::new("--identity"), &identity]));
    assert!(std::fs::read(&plain).unwrap().starts_with(b"PK"), "a Word package inside");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn seal_options_need_a_vault_output_and_take_no_password_on_the_command_line() {
    let d = dir("usage");
    let (input, out) = (d.join("in.txt"), d.join("out.docx"));
    std::fs::write(&input, SECRET).unwrap();
    let wrong = cli(&[Path::new("convert"), &input, &out, Path::new("--seal-keyfile"), &input]);
    assert!(!wrong.status.success() && !out.exists());
    let refused = cli(&[Path::new("vault"), Path::new("encrypt"), &input, Path::new("--password"), Path::new("visible")]);
    assert_eq!(refused.status.code(), Some(2), "a password in the arguments is readable by other processes");
    let _ = std::fs::remove_dir_all(&d);
}
