# Encryption in inkwarden

inkwarden is a fork of WordCraft built around protecting the files it creates. It offers three
ways to encrypt and matching ways to decrypt:

| Method | What it protects | Opened with | Where |
|---|---|---|---|
| **Vault** (`.inkv`) | any file: documents in every save format (Word, OpenDocument, PDF, HTML, Markdown, text…), and any other file | a password, a key file or a recipient's identity; one vault can hold several of each | `vault.*` commands, `file.save` to a `….inkv` name, `wordcraft-cli convert … x.inkv`, `wordcraft-cli vault`, `inkvault` |
| **Word password** | `.docx`, `.docm`, `.dotx`, `.dotm` | the password | `file.encrypt`, `file.save` with `password`, CLI `--password-file` |
| **OpenDocument password** | `.odt`, `.ott` | the password | as for Word |

The Word and OpenDocument passwords use those formats' own encryption, so other word processors
open the files. A vault is inkwarden's own format: it protects any file, supports key files and
public-key recipients, and authenticates every byte, but only inkwarden and `inkvault` open it.
The two can be combined: a Word file with a password can itself be sealed in a vault.

`vault.methods` (or `inkvault methods --json`) lists every method this build supports.

## Quick start

From the command line, with the standalone tool (`cargo build --release -p wordcraft-inkvault`):

```sh
# A password, read from a file, from stdin or from an environment variable; never an argument.
inkvault encrypt report.pdf --password-file pw.txt            # writes report.pdf.inkv
inkvault decrypt report.pdf.inkv --password-stdin < pw.txt    # writes report.pdf

# A key pair: share the public key, keep the identity file private (it is written 0600).
inkvault keygen --out me.identity --public-out me.pub
inkvault encrypt notes.docx --recipients-file me.pub --recipient inkvault-pub:…colleague…
inkvault decrypt notes.docx.inkv --identity me.identity

# A key file, for example on a USB stick.
inkvault keyfile --out /media/stick/door.key
inkvault encrypt archive.tar --keyfile /media/stick/door.key --password-env ARCHIVE_PW

# Who can open a vault, changed without decrypting it to disk.
inkvault inspect notes.docx.inkv
inkvault rekey notes.docx.inkv --identity me.identity --add-keyfile door.key --remove kind:password
```

`wordcraft-cli vault …` is the same tool. `wordcraft-cli` also reads and writes vaults directly:

```sh
wordcraft-cli convert draft.md minutes.docx.inkv --seal-password-file pw.txt --seal-recipient inkvault-pub:…
wordcraft-cli text minutes.docx.inkv --identity me.identity
wordcraft-cli convert minutes.docx.inkv minutes.pdf.inkv --password-file pw.txt   # sealed again with the same password
```

In the app and through MCP or the control channel:

```json
{"command": "vault.protect", "params": {"password": "…", "recipients": ["inkvault-pub:…"], "strength": "moderate"}}
{"command": "file.save", "params": {"path": "/docs/minutes.docx.inkv"}}
{"command": "vault.addIdentity", "params": {"path": "/keys/me.identity"}}
{"command": "file.open", "params": {"path": "/docs/minutes.docx.inkv"}}
```

## Vaults in the app

- **The inner format** comes from the name before `.inkv`: `report.pdf.inkv` holds a PDF,
  `notes.odt.inkv` an OpenDocument file, `notes.inkv` a Word document. The name it was sealed
  under is stored encrypted inside the vault.
- **Opening** (`file.open`, the Open dialog's *Encrypted vault* filter, every CLI command) tries
  the identities and key files loaded for this run (`vault.addIdentity`, `vault.addKeyfile`,
  CLI `--identity`, `--keyfile`), then the password. A vault with a password slot asks for the
  password as a protected Word file does; a vault with only key-file or recipient slots says
  which kind of key to load.
- **Saving.** A document opened from a vault is saved back into one with the credential that
  opened it. `vault.protect` sets or replaces the locks (`"keep": true` adds to them), and
  `vault.unprotect` removes them. A vault can only be saved under credentials the app has: other
  recipients' slots cannot be recreated from the file, so a save that seals with fewer slots than
  the vault had says so in its result (`vault.warning`). `vault.rekey` changes a vault's slots
  while keeping all of them.
- **Saving elsewhere.** Saving a vault-protected document under a name that does not end in
  `.inkv` writes it unencrypted and says so in the result's `warning`. `vault.export` writes an
  encrypted copy and leaves the document's own file and locks as they are.
- **Recovery copies.** While a document has vault locks (or a Word or OpenDocument password),
  no recovery copy is written. Copies already on disk are removed when the locks are set, as
  they are for `file.encrypt`.
- **Keys in memory.** Loaded identities and key files stay in memory for this run only; they are
  zeroed by `vault.forgetKeys` or on exit. `vault.keys` lists their fingerprints and ids, never the
  keys. Passwords and key paths are never recorded in macros or Repeat.
- **The web build** opens vaults that arrive as data but cannot seal them, because it has no
  secure random source wired up yet. It says so rather than writing a plain file.

### Commands

| Command | Does |
|---|---|
| `vault.protect` | the locks `.inkv` saves are sealed under: `password`, `strength`, `keyfiles`, `recipients`, `cipher`, `label`, `keep` |
| `vault.unprotect` | removes them |
| `vault.status` | the document's locks and the loaded keys |
| `vault.export` | writes an encrypted copy (`path` ending in `.inkv`) |
| `vault.encryptFile`, `vault.decryptFile` | any file up to 1 GB; the decrypted file is readable by its owner only |
| `vault.rekey` | adds and removes slots (`add`, `remove`: `"2"`, `"kind:password"`, `"label:…"`, `"recipient:<fingerprint>"`) |
| `vault.inspect` | version, cipher, chunk size and slots; needs no key |
| `vault.keygen`, `vault.keyfile` | a new identity (0600) with its public key, or a new key file |
| `vault.addIdentity`, `vault.addKeyfile`, `vault.forgetKeys`, `vault.keys` | the keys this run opens vaults with |
| `vault.methods` | every encryption method this build supports |

## Choosing a method

- **To share with people who use inkwarden:** seal to their recipient keys. Nobody needs to
  agree on a password, and each person can be added or removed with `rekey`.
- **To keep a file for yourself:** use a strong password (`--strength moderate` or `sensitive`
  for archives), a key file stored apart from the vault, or both as two slots so either opens it.
- **To send to someone using another word processor:** use the Word or OpenDocument password.
  Send the password through another channel.
- **To protect a PDF, an HTML page or any other file:** only a vault encrypts those.

## Vault format, version 1

All integers are little-endian unless noted. Binary values in the slot JSON are standard base64
with padding.

### Fixed header (30 bytes)

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | magic `INKVAULT` |
| 8 | 1 | version, `1` |
| 9 | 1 | cipher: `1` XChaCha20-Poly1305, `2` AES-256-GCM |
| 10 | 1 | chunk size exponent `n`, 12 ≤ n ≤ 24 (chunk = 2ⁿ bytes; default 16, 64 KiB) |
| 11 | 19 | random nonce prefix |

It is followed by a `u32` length and a UTF-8 JSON array of key slots: at most 1 MiB and 64 slots,
and at least 1. Readers keep slots of unknown kinds when rekeying and skip them when opening.

### Content

One random 256-bit content key (the DEK) encrypts the plaintext:

```
u32 metadata length ‖ metadata JSON {"name": "report.pdf"} ‖ file contents
```

The plaintext is cut into chunks of exactly 2ⁿ bytes; the last chunk is shorter, possibly empty.
Each chunk is encrypted on its own with the vault's cipher and a 16-byte tag. Its nonce is:

- XChaCha20-Poly1305 (24 bytes): the 19-byte prefix, the chunk counter (`u32` big-endian, from 0),
  and `1` for the last chunk or `0` otherwise;
- AES-256-GCM (12 bytes): the first 7 bytes of the prefix, the counter, and the last flag.

The associated data of every chunk is the 30-byte fixed header. This is the STREAM construction:
reordered, dropped, duplicated or appended chunks fail to authenticate. A file cut after a
non-final chunk is reported as truncated. Readers write no plaintext from a chunk before it
authenticates. The inkvault tool writes to a temporary file and renames it only when the whole
vault has authenticated, so a damaged vault leaves no partial output.

### Key slots

Each slot wraps the DEK with a 256-bit key-encryption key (KEK). The wrap uses the vault's cipher,
a random nonce of the cipher's length (`nonce`) and the associated data
`fixed header ‖ 0x00 ‖ kind`. The wrapped DEK and its tag go in `key`. Every slot may carry a
`label`.

| `kind` | Fields | KEK |
|---|---|---|
| `password` | `kdf: "argon2id"`, `m` (KiB), `t`, `p`, `salt` (16 bytes) | Argon2id v1.3 of the UTF-8 password, 32-byte output |
| `keyfile` | `id` (first 8 bytes of SHA-256 of the key file, hex), `salt` (32 bytes) | HKDF-SHA256(salt, key file bytes, info `inkvault v1 keyfile kek`) |
| `x25519` | `recipient` (fingerprint), `epk` (ephemeral public key) | HKDF-SHA256(salt `epk ‖ recipient public key`, X25519 shared secret, info `inkvault v1 x25519 kek`); an all-zero shared secret is refused |

Password strengths: `interactive` (64 MiB, t = 3, the default), `moderate` (256 MiB, t = 3) and
`sensitive` (1 GiB, t = 4), all with p = 1. Readers refuse `m` above 2 GiB or below 8 MiB, and
`t` or `p` above 16, so a hostile file cannot make opening use unbounded memory or time. They try
at most 16 password slots.

A key file is any file of 16 bytes to 16 MiB; its whole content is the key.
`inkvault keyfile` writes `INKVAULT-KEYFILE:` followed by 32 random bytes in base64url.

### Key text forms

- Recipient (public): `inkvault-pub:` followed by base64url without padding of the 32-byte X25519
  public key and the first 4 bytes of its SHA-256, which catches typing errors.
- Identity (secret): a text file with `#` comment lines and one line
  `INKVAULT-SECRET-KEY:` + base64url(32-byte secret ‖ 4-byte checksum). It is created with mode
  0600.
- Fingerprint: the first 8 bytes of SHA-256 of the public key, in hex.

## Implementation

- `crates/vault` (`wordcraft-vault`): the format, with no I/O beyond `Read` and `Write`. Its
  `tool` feature is the `inkvault` command line, built as `apps/inkvault` and as
  `wordcraft-cli vault`.
- `crates/engine/src/vault.rs`: opening and saving `.inkv` documents, and the keys loaded for
  this run. `crates/engine/src/cmd/vault.rs`: the `vault.*` commands.
- Cryptography comes from the RustCrypto crates (`chacha20poly1305`, `aes-gcm`, `argon2`,
  `hkdf`, `sha2`) and `x25519-dalek`. Keys and plaintext buffers are zeroed when dropped
  (`zeroize`). The workspace forbids `unsafe`.
- Tests: `cargo test -p wordcraft-vault -p wordcraft-inkvault`, and the `vault` tests of
  `wordcraft-engine` and `wordcraft-cli`. They cover round trips for every lock and cipher, wrong
  and missing keys, tampering, truncation, reordered chunks, a changed header, hostile slot lists
  and KDF costs, rekeying, file permissions, and that no plaintext or temporary file is left
  behind after a failure.

### Limits

- The vault hides the contents and the inner file name, not the vault's size or the number and
  kinds of its slots, which `inspect` shows.
- Opening a vault with `file.open` or `vault.decryptFile` reads it into memory (up to 2 GB for a
  document and 1 GB for a file); `inkvault` streams files of any size.
- Losing every credential of a vault loses its contents: there is no recovery key.
