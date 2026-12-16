//! The `inkvault` command line: generate keys, encrypt and decrypt any file, inspect a vault and
//! change its key slots. The standalone `inkvault` binary and `wordcraft-cli vault` both run it.
//!
//! Secrets never come from the command line itself (any other process can read it): passwords
//! come from a file, an environment variable or a line on standard input, keys from files.
//! Outputs are written to a temporary file beside the target and renamed into place only when
//! complete, so a wrong key, a damaged vault or a full disk never leaves a partial file behind.

use std::ffi::OsString;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::{
    Cipher, Identity, Lock, MAX_KEYFILE, Metadata, Recipient, SealOptions, SlotFilter, Strength, Unlock, VaultError, generate_keyfile, inspect,
    methods, open_stream, rekey, seal_stream,
};

/// Usage text; `{prog}` is replaced with the program name.
pub const USAGE: &str = "\
{prog} — encrypt and decrypt any file (inkwarden vault, .inkv)

USAGE:
  {prog} encrypt <in|-> [-o <out|->] LOCKS… [--cipher xchacha20poly1305|aes256gcm]
                 [--strength interactive|moderate|sensitive] [--label TEXT] [--force]
        seal a file; give one or more locks, any of which opens it:
          --password-file F | --password-env VAR | --password-stdin   a password (Argon2id)
          --keyfile F                     a key file (repeatable)
          --recipient inkvault-pub:…      a recipient public key (repeatable)
          --recipients-file F             one recipient per line (# comments)
        the output defaults to <in>.inkv
  {prog} decrypt <in|-> [-o <out|->] KEYS… [--force]
        open a vault with any of:
          --password-file F | --password-env VAR | --password-stdin
          --keyfile F   --identity F      (each repeatable)
        the output defaults to <in> without .inkv
  {prog} inspect <in> [--json]       cipher and key slots, without opening
  {prog} rekey <in> [-o <out>] KEYS… [--add-password-file F | --add-password-env VAR]
               [--add-keyfile F]… [--add-recipient R]… [--remove FILTER]… [--strength S]
               [--label TEXT] [--force]
        add or remove key slots without re-encrypting; FILTER is a slot index, kind:password,
        kind:keyfile, kind:x25519, label:TEXT or recipient:FINGERPRINT; rewrites <in> unless -o
  {prog} keygen --out <identity-file> [--public-out <file>] [--force]
        new X25519 identity; prints its public key (share that, keep the file private)
  {prog} keyfile --out <file> [--force]          new random key file
  {prog} methods [--json]            ciphers and lock kinds this build supports
  {prog} -h | --help

Exit status: 0 success, 1 failure (wrong key, damaged file, I/O), 2 usage error.
";

/// A failed run: the message for stderr and the exit status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolError {
    /// 1 for a failure, 2 for a usage error.
    pub code: u8,
    /// What went wrong.
    pub message: String,
}

impl ToolError {
    fn usage(message: impl Into<String>) -> ToolError {
        ToolError { code: 2, message: message.into() }
    }

    fn fail(message: impl Into<String>) -> ToolError {
        ToolError { code: 1, message: message.into() }
    }
}

impl From<VaultError> for ToolError {
    fn from(e: VaultError) -> Self {
        let code = if matches!(e, VaultError::Invalid(_)) { 2 } else { 1 };
        ToolError { code, message: e.to_string() }
    }
}

/// Run the standalone binary: print errors to stderr and turn the result into an exit status.
pub fn main_with(args: Vec<OsString>, prog: &str) -> std::process::ExitCode {
    match run(&args, prog) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            let _ = writeln!(std::io::stderr().lock(), "{prog}: error: {}", e.message);
            std::process::ExitCode::from(e.code)
        }
    }
}

/// Run one `inkvault` command (`args` without the program name).
///
/// # Errors
/// A usage error (code 2) or a failure (code 1), with its message.
pub fn run(args: &[OsString], prog: &str) -> Result<(), ToolError> {
    let args: Vec<String> = args
        .iter()
        .map(|a| a.clone().into_string().map_err(|_| ToolError::usage("arguments must be valid Unicode (rename the file)")))
        .collect::<Result<_, _>>()?;
    let usage = USAGE.replace("{prog}", prog);
    let Some((cmd, rest)) = args.split_first() else {
        return Err(ToolError::usage(format!("missing command\n\n{usage}")));
    };
    if rest.iter().any(|a| a == "-h" || a == "--help") || matches!(cmd.as_str(), "-h" | "--help" | "help") {
        return out(usage.as_bytes());
    }
    let opts = Opts::parse(rest)?;
    match cmd.as_str() {
        "encrypt" => encrypt(&opts),
        "decrypt" => decrypt(&opts),
        "inspect" => inspect_cmd(&opts),
        "rekey" => rekey_cmd(&opts),
        "keygen" => keygen(&opts),
        "keyfile" => keyfile(&opts),
        "methods" => methods_cmd(&opts),
        other => Err(ToolError::usage(format!("unknown command `{other}`\n\n{usage}"))),
    }
}

/// Options that take a value, and flags.
const VALUED: &[&str] = &[
    "-o",
    "--out",
    "--password-file",
    "--password-env",
    "--keyfile",
    "--recipient",
    "--recipients-file",
    "--identity",
    "--cipher",
    "--strength",
    "--label",
    "--add-password-file",
    "--add-password-env",
    "--add-keyfile",
    "--add-recipient",
    "--remove",
    "--public-out",
];
const FLAGS: &[&str] = &["--password-stdin", "--force", "--json"];

struct Opts {
    positionals: Vec<String>,
    values: Vec<(String, String)>,
    flags: Vec<String>,
}

impl Opts {
    fn parse(args: &[String]) -> Result<Opts, ToolError> {
        let mut o = Opts { positionals: Vec::new(), values: Vec::new(), flags: Vec::new() };
        let mut it = args.iter();
        while let Some(a) = it.next() {
            if VALUED.contains(&a.as_str()) {
                let v = it.next().ok_or_else(|| ToolError::usage(format!("{a} needs a value")))?;
                o.values.push((a.clone(), v.clone()));
            } else if FLAGS.contains(&a.as_str()) {
                o.flags.push(a.clone());
            } else if a.starts_with("--") {
                if a.starts_with("--password=") || a == "--password" {
                    return Err(ToolError::usage(
                        "passwords are not taken on the command line (other programs can read it): use --password-file, --password-env or --password-stdin",
                    ));
                }
                return Err(ToolError::usage(format!("unknown option {a}")));
            } else {
                o.positionals.push(a.clone());
            }
        }
        Ok(o)
    }

    fn all(&self, name: &str) -> Vec<&str> {
        self.values.iter().filter(|(k, _)| k == name).map(|(_, v)| v.as_str()).collect()
    }

    fn one(&self, names: &[&str]) -> Result<Option<&str>, ToolError> {
        let found: Vec<&str> = names.iter().flat_map(|n| self.all(n)).collect();
        match found.as_slice() {
            [] => Ok(None),
            [v] => Ok(Some(v)),
            _ => Err(ToolError::usage(format!("{} given more than once", names[0]))),
        }
    }

    fn flag(&self, name: &str) -> bool {
        self.flags.iter().any(|f| f == name)
    }

    fn input(&self) -> Result<&str, ToolError> {
        match self.positionals.as_slice() {
            [one] => Ok(one),
            [] => Err(ToolError::usage("missing input file")),
            _ => Err(ToolError::usage(format!("unexpected argument `{}`", self.positionals[1]))),
        }
    }

    fn no_positionals(&self) -> Result<(), ToolError> {
        match self.positionals.first() {
            None => Ok(()),
            Some(p) => Err(ToolError::usage(format!("unexpected argument `{p}`"))),
        }
    }
}

fn out(bytes: &[u8]) -> Result<(), ToolError> {
    let mut stdout = std::io::stdout().lock();
    stdout.write_all(bytes).and_then(|()| stdout.flush()).map_err(|e| ToolError::fail(format!("stdout: {e}")))
}

fn read_capped(path: &str, cap: usize, what: &str) -> Result<Zeroizing<Vec<u8>>, ToolError> {
    let file = File::open(path).map_err(|e| ToolError::fail(format!("{what} {path}: {e}")))?;
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(cap as u64 + 1).read_to_end(&mut bytes).map_err(|e| ToolError::fail(format!("{what} {path}: {e}")))?;
    if bytes.len() > cap {
        return Err(ToolError::fail(format!("{what} {path} is larger than {} KB", cap >> 10)));
    }
    Ok(bytes)
}

/// The first line of a password file, without its line break.
fn password_from_file(path: &str) -> Result<Zeroizing<String>, ToolError> {
    let bytes = read_capped(path, 64 << 10, "password file")?;
    let text = std::str::from_utf8(&bytes).map_err(|_| ToolError::fail(format!("password file {path} is not UTF-8")))?;
    let line = text.lines().next().unwrap_or("");
    Ok(Zeroizing::new(line.to_string()))
}

fn password_from_env(var: &str) -> Result<Zeroizing<String>, ToolError> {
    std::env::var(var).map(Zeroizing::new).map_err(|_| ToolError::usage(format!("environment variable {var} is not set (or not UTF-8)")))
}

fn password_from_stdin() -> Result<Zeroizing<String>, ToolError> {
    let mut line = Zeroizing::new(String::new());
    std::io::stdin().read_line(&mut line).map_err(|e| ToolError::fail(format!("stdin: {e}")))?;
    let trimmed = line.trim_end_matches(['\r', '\n']).len();
    line.truncate(trimmed);
    Ok(line)
}

/// The password the options name, if any (`prefix` is `--` or `--add-`).
fn password(o: &Opts, prefix: &str) -> Result<Option<Zeroizing<String>>, ToolError> {
    let file = o.one(&[&format!("{prefix}password-file")])?;
    let env = o.one(&[&format!("{prefix}password-env")])?;
    let stdin = prefix == "--" && o.flag("--password-stdin");
    match (file, env, stdin) {
        (None, None, false) => Ok(None),
        (Some(f), None, false) => password_from_file(f).map(Some),
        (None, Some(v), false) => password_from_env(v).map(Some),
        (None, None, true) => {
            if o.positionals.first().is_some_and(|p| p == "-") {
                return Err(ToolError::usage("--password-stdin can't be used when the input is standard input"));
            }
            password_from_stdin().map(Some)
        }
        _ => Err(ToolError::usage("give the password one way only")),
    }
}

fn strength(o: &Opts) -> Result<Strength, ToolError> {
    Ok(o.one(&["--strength"])?.map(Strength::parse).transpose()?.unwrap_or_default())
}

fn label(o: &Opts) -> Result<String, ToolError> {
    Ok(o.one(&["--label"])?.unwrap_or("").to_string())
}

fn recipients_from_file(path: &str) -> Result<Vec<Recipient>, ToolError> {
    let bytes = read_capped(path, 1 << 20, "recipients file")?;
    let text = std::str::from_utf8(&bytes).map_err(|_| ToolError::fail(format!("recipients file {path} is not UTF-8")))?;
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| Recipient::parse(l).map_err(|e| ToolError::fail(format!("{path}: {e}"))))
        .collect()
}

/// The locks `encrypt` (prefix `--`) or `rekey` (prefix `--add-`) seals with.
fn locks(o: &Opts, prefix: &str) -> Result<Vec<Lock>, ToolError> {
    let strength = strength(o)?;
    let label = label(o)?;
    let mut locks = Vec::new();
    if let Some(pw) = password(o, prefix)? {
        if pw.is_empty() {
            return Err(ToolError::usage("the password is empty"));
        }
        locks.push(Lock::Password { password: pw, strength, label: None }.with_label(&label));
    }
    for path in o.all(&format!("{prefix}keyfile")) {
        locks.push(Lock::keyfile(&read_capped(path, MAX_KEYFILE, "key file")?).with_label(&label));
    }
    for text in o.all(&format!("{prefix}recipient")) {
        locks.push(Lock::recipient(Recipient::parse(text)?).with_label(&label));
    }
    if prefix == "--" {
        for path in o.all("--recipients-file") {
            locks.extend(recipients_from_file(path)?.into_iter().map(|r| Lock::recipient(r).with_label(&label)));
        }
    }
    Ok(locks)
}

/// Credentials that may open a vault: passwords, key files and identities.
struct Keys {
    passwords: Vec<Zeroizing<String>>,
    keyfiles: Vec<Zeroizing<Vec<u8>>>,
    identities: Vec<Identity>,
}

impl Keys {
    fn from(o: &Opts) -> Result<Keys, ToolError> {
        let mut keys = Keys { passwords: Vec::new(), keyfiles: Vec::new(), identities: Vec::new() };
        if let Some(pw) = password(o, "--")? {
            keys.passwords.push(pw);
        }
        for path in o.all("--keyfile") {
            keys.keyfiles.push(read_capped(path, MAX_KEYFILE, "key file")?);
        }
        for path in o.all("--identity") {
            let text = read_capped(path, 64 << 10, "identity file")?;
            let text = std::str::from_utf8(&text).map_err(|_| ToolError::fail(format!("identity file {path} is not UTF-8")))?;
            keys.identities.push(Identity::parse(text).map_err(|e| ToolError::fail(format!("{path}: {e}")))?);
        }
        if keys.passwords.is_empty() && keys.keyfiles.is_empty() && keys.identities.is_empty() {
            return Err(ToolError::usage("give a password (--password-file, --password-env, --password-stdin), --keyfile or --identity"));
        }
        Ok(keys)
    }

    fn unlocks(&self) -> Vec<Unlock<'_>> {
        let mut u: Vec<Unlock<'_>> = self.identities.iter().map(Unlock::Identity).collect();
        u.extend(self.keyfiles.iter().map(|k| Unlock::Keyfile(k)));
        u.extend(self.passwords.iter().map(|p| Unlock::Password(p)));
        u
    }
}

/// Write `out` atomically: into a new temporary file beside `path`, renamed over it once `fill`
/// succeeds; removed if it fails.
fn write_atomic(path: &Path, force: bool, private: bool, fill: impl FnOnce(&mut dyn Write) -> Result<(), ToolError>) -> Result<(), ToolError> {
    if path.exists() && !force {
        return Err(ToolError::fail(format!("{} exists (use --force to replace it)", path.display())));
    }
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "out".into());
    let suffix: String = crate::random::bytes::<6>().map_err(ToolError::from)?.iter().map(|b| format!("{b:02x}")).collect();
    let tmp = dir.join(format!(".{name}.{suffix}.inkvault-tmp"));
    let file = create_new(&tmp, private).map_err(|e| ToolError::fail(format!("{}: {e}", tmp.display())))?;
    let mut w = BufWriter::new(file);
    let result = fill(&mut w).and_then(|()| {
        let file = w.into_inner().map_err(|e| ToolError::fail(format!("{}: {}", path.display(), e.error())))?;
        file.sync_all().map_err(|e| ToolError::fail(format!("{}: {e}", path.display())))
    });
    match result {
        Ok(()) => std::fs::rename(&tmp, path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            ToolError::fail(format!("{}: {e}", path.display()))
        }),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// Create a new file; `private` makes it readable by its owner only on Unix (identity files).
fn create_new(path: &Path, private: bool) -> std::io::Result<File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(if private { 0o600 } else { 0o644 });
    }
    #[cfg(not(unix))]
    let _ = private;
    opts.open(path)
}

fn source(input: &str) -> Result<Box<dyn Read>, ToolError> {
    if input == "-" {
        return Ok(Box::new(std::io::stdin().lock()));
    }
    let file = File::open(input).map_err(|e| ToolError::fail(format!("{input}: {e}")))?;
    Ok(Box::new(BufReader::new(file)))
}

/// Run `fill` writing to `target` (`-` for standard output).
fn sink(target: &str, force: bool, fill: impl FnOnce(&mut dyn Write) -> Result<(), ToolError>) -> Result<(), ToolError> {
    if target == "-" {
        let mut stdout = std::io::stdout().lock();
        fill(&mut stdout)?;
        return stdout.flush().map_err(|e| ToolError::fail(format!("stdout: {e}")));
    }
    write_atomic(Path::new(target), force, false, fill)
}

fn encrypt(o: &Opts) -> Result<(), ToolError> {
    let input = o.input()?;
    let locks = locks(o, "--")?;
    if locks.is_empty() {
        return Err(ToolError::usage("give at least one lock: --password-file, --password-env, --password-stdin, --keyfile or --recipient"));
    }
    let cipher = o.one(&["--cipher"])?.map(Cipher::parse).transpose()?.unwrap_or_default();
    let target = match o.one(&["-o", "--out"])? {
        Some(t) => t.to_string(),
        None if input == "-" => "-".to_string(),
        None => format!("{input}.{}", crate::EXTENSION),
    };
    let metadata = if input == "-" { Metadata::default() } else { Metadata::named(input) };
    let options = SealOptions { cipher, ..SealOptions::default() };
    let reader = source(input)?;
    sink(&target, o.flag("--force"), |w| seal_stream(reader, w, &metadata, &locks, &options).map_err(ToolError::from))?;
    if target != "-" {
        let _ = writeln!(std::io::stderr().lock(), "encrypted {input} → {target} ({}, {} key slot(s))", cipher.name(), locks.len());
    }
    Ok(())
}

fn decrypt(o: &Opts) -> Result<(), ToolError> {
    let input = o.input()?;
    let keys = Keys::from(o)?;
    let target = match o.one(&["-o", "--out"])? {
        Some(t) => t.to_string(),
        None if input == "-" => "-".to_string(),
        None => match input.strip_suffix(&format!(".{}", crate::EXTENSION)) {
            Some(stem) if !stem.is_empty() => stem.to_string(),
            _ => return Err(ToolError::usage(format!("{input} doesn't end in .{}: name the output with -o", crate::EXTENSION))),
        },
    };
    let reader = source(input)?;
    let unlocks = keys.unlocks();
    let mut name = None;
    sink(&target, o.flag("--force"), |w| {
        name = open_stream(reader, w, &unlocks).map_err(ToolError::from)?.name;
        Ok(())
    })?;
    if target != "-" {
        let original = name.map(|n| format!(" (sealed as {n})")).unwrap_or_default();
        let _ = writeln!(std::io::stderr().lock(), "decrypted {input} → {target}{original}");
    }
    Ok(())
}

fn read_vault(path: &str) -> Result<Vec<u8>, ToolError> {
    std::fs::read(path).map_err(|e| ToolError::fail(format!("{path}: {e}")))
}

fn inspect_cmd(o: &Opts) -> Result<(), ToolError> {
    let input = o.input()?;
    let info = inspect(&read_vault(input)?)?;
    if o.flag("--json") {
        return out(format!("{}\n", info.to_json()).as_bytes());
    }
    let mut text = format!(
        "{input}: inkwarden vault v{}, {}, {} KiB chunks, {} bytes encrypted\n",
        info.version,
        info.cipher.name(),
        info.chunk_size >> 10,
        info.body_len
    );
    for s in &info.slots {
        let label = s.label.as_deref().map(|l| format!(" [{l}]")).unwrap_or_default();
        text.push_str(&format!("  slot {}: {}{label} — {}\n", s.index, s.kind, s.detail));
    }
    out(text.as_bytes())
}

fn rekey_cmd(o: &Opts) -> Result<(), ToolError> {
    let input = o.input()?;
    if input == "-" {
        return Err(ToolError::usage("rekey needs a file, not standard input"));
    }
    let keys = Keys::from(o)?;
    let add = locks(o, "--add-")?;
    let remove = o.all("--remove").into_iter().map(SlotFilter::parse).collect::<Result<Vec<_>, _>>()?;
    if add.is_empty() && remove.is_empty() {
        return Err(ToolError::usage("nothing to change: give --add-… or --remove"));
    }
    let bytes = rekey(&read_vault(input)?, &keys.unlocks(), &add, &remove)?;
    let (target, force) = match o.one(&["-o", "--out"])? {
        Some(t) => (t.to_string(), o.flag("--force")),
        None => (input.to_string(), true),
    };
    write_atomic(Path::new(&target), force, false, |w| w.write_all(&bytes).map_err(|e| ToolError::fail(format!("{target}: {e}"))))?;
    let slots = inspect(&bytes)?.slots.len();
    let _ = writeln!(std::io::stderr().lock(), "rekeyed {input} → {target}: {slots} key slot(s)");
    Ok(())
}

fn keygen(o: &Opts) -> Result<(), ToolError> {
    o.no_positionals()?;
    let path = o.one(&["-o", "--out"])?.ok_or_else(|| ToolError::usage("keygen needs --out <identity-file>"))?;
    let id = Identity::generate()?;
    let text = id.to_file_text();
    write_atomic(Path::new(path), o.flag("--force"), true, |w| w.write_all(text.as_bytes()).map_err(|e| ToolError::fail(format!("{path}: {e}"))))?;
    let public = id.recipient().to_text();
    if let Some(p) = o.one(&["--public-out"])? {
        write_atomic(Path::new(p), o.flag("--force"), false, |w| writeln!(w, "{public}").map_err(|e| ToolError::fail(format!("{p}: {e}"))))?;
    }
    let _ = writeln!(std::io::stderr().lock(), "wrote identity {path} (keep it private); its public key:");
    out(format!("{public}\n").as_bytes())
}

fn keyfile(o: &Opts) -> Result<(), ToolError> {
    o.no_positionals()?;
    let path = o.one(&["-o", "--out"])?.ok_or_else(|| ToolError::usage("keyfile needs --out <file>"))?;
    let text = generate_keyfile()?;
    write_atomic(Path::new(path), o.flag("--force"), true, |w| w.write_all(text.as_bytes()).map_err(|e| ToolError::fail(format!("{path}: {e}"))))?;
    let _ = writeln!(std::io::stderr().lock(), "wrote key file {path} (keep it private)");
    Ok(())
}

fn methods_cmd(o: &Opts) -> Result<(), ToolError> {
    o.no_positionals()?;
    if o.flag("--json") {
        return out(format!("{}\n", methods()).as_bytes());
    }
    out(b"ciphers:  xchacha20poly1305 (default), aes256gcm\n\
locks:    password (Argon2id: interactive 64 MiB, moderate 256 MiB, sensitive 1 GiB)\n\
          keyfile  (any file of 16+ bytes, or `keyfile --out`; HKDF-SHA256)\n\
          x25519   (recipient public keys from `keygen`; ephemeral ECDH + HKDF-SHA256)\n\
A vault may carry several locks; any one of them opens it.\n")
}
