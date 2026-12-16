//! `inkvault`: encrypt and decrypt any file (inkwarden vault, `.inkv`) without the word processor.
//! The commands live in `wordcraft_vault::tool`, which `wordcraft-cli vault` runs too.

fn main() -> std::process::ExitCode {
    wordcraft_vault::tool::main_with(std::env::args_os().skip(1).collect(), "inkvault")
}
