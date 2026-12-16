//! inkwarden vault (`.inkv`): authenticated encryption for any file the app writes — a Word
//! document, PDF, HTML page, text file or anything else.
//!
//! A vault has one random 256-bit content key. The contents are encrypted with it in chunks
//! (XChaCha20-Poly1305 or AES-256-GCM, the STREAM construction: each chunk's nonce carries its
//! counter and a last-chunk flag, so reordering, dropping or truncating chunks is detected). The
//! content key is wrapped in one or more *key slots*, each a different way to open the file:
//!
//! - a **password**, stretched with Argon2id;
//! - a **key file** (any file of 16+ bytes, or one from [`generate_keyfile`]), through HKDF-SHA256;
//! - an **X25519 recipient** public key ([`Recipient`]), through ephemeral ECDH and HKDF-SHA256,
//!   opened by the matching [`Identity`].
//!
//! Any slot opens the file. Slots are added or removed with [`rekey`] without re-encrypting the
//! contents. The format is specified in `docs/encryption.md`.

mod cipher;
mod error;
mod keys;
mod random;
mod slots;
#[cfg(feature = "tool")]
pub mod tool;

use std::io::{Cursor, Read, Write};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

pub use cipher::Cipher;
pub use error::{Result, VaultError};
pub use keys::{
    IDENTITY_PREFIX, Identity, KEYFILE_PREFIX, MAX_KEYFILE, MIN_KEYFILE, RECIPIENT_PREFIX, Recipient, fingerprint, generate_keyfile, keyfile_id,
};
pub use slots::{Lock, MAX_M_KIB, MAX_P, MAX_T, MIN_M_KIB, Strength, Unlock};

use cipher::{Keyed, TAG_LEN};
use slots::Slot;

/// The signature every vault starts with.
pub const MAGIC: &[u8; 8] = b"INKVAULT";
/// The format version this build writes and reads.
pub const VERSION: u8 = 1;
/// The usual file extension.
pub const EXTENSION: &str = "inkv";
/// Default chunk size: 2^16 = 64 KiB.
pub const DEFAULT_CHUNK_LOG2: u8 = 16;
/// Smallest and largest chunk size exponents accepted.
pub const CHUNK_LOG2_RANGE: std::ops::RangeInclusive<u8> = 12..=24;
/// Largest slot list (JSON) accepted.
pub const MAX_SLOTS_JSON: usize = 1 << 20;
/// Most key slots in one vault.
pub const MAX_SLOTS: usize = 64;
/// Largest metadata block (JSON) accepted.
pub const MAX_METADATA: usize = 64 << 10;

/// Bytes of the fixed header: magic, version, cipher, chunk size, nonce prefix.
const FIXED_LEN: usize = 8 + 1 + 1 + 1 + NONCE_PREFIX_LEN;
const NONCE_PREFIX_LEN: usize = 19;

/// What a vault says about its contents, encrypted with them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Metadata {
    /// The sealed file's name when it was encrypted (`report.pdf`), without folders.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

impl Metadata {
    /// Metadata naming the sealed file; only the last path component is kept.
    pub fn named(name: &str) -> Metadata {
        let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
        Metadata { name: (!base.is_empty()).then(|| base.to_string()) }
    }
}

/// How a vault is sealed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealOptions {
    /// The content cipher.
    pub cipher: Cipher,
    /// Chunk size exponent (see [`CHUNK_LOG2_RANGE`]).
    pub chunk_log2: u8,
}

impl Default for SealOptions {
    fn default() -> Self {
        SealOptions { cipher: Cipher::default(), chunk_log2: DEFAULT_CHUNK_LOG2 }
    }
}

/// A vault's decrypted contents.
#[derive(Debug)]
pub struct Opened {
    /// The metadata sealed with the contents.
    pub metadata: Metadata,
    /// The contents; zeroed when dropped.
    pub data: Zeroizing<Vec<u8>>,
}

/// One key slot, as [`inspect`] describes it: never a secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SlotInfo {
    /// Position in the header, from 0 (what `rekey --remove` takes).
    pub index: usize,
    /// `password`, `keyfile`, `x25519`, or a newer version's kind.
    pub kind: String,
    /// The label given when the slot was made.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// KDF costs, key-file id or recipient fingerprint.
    pub detail: String,
}

/// What a vault's unencrypted header says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    /// Format version.
    pub version: u8,
    /// Content cipher.
    pub cipher: Cipher,
    /// Plaintext bytes per chunk.
    pub chunk_size: usize,
    /// Key slots.
    pub slots: Vec<SlotInfo>,
    /// Bytes of encrypted contents after the header.
    pub body_len: u64,
}

impl Info {
    /// As JSON, for the CLI and the engine.
    pub fn to_json(&self) -> Value {
        json!({
            "format": "inkvault",
            "version": self.version,
            "cipher": self.cipher.name(),
            "chunkSize": self.chunk_size,
            "slots": self.slots,
            "bodyBytes": self.body_len,
        })
    }
}

/// Which slots [`rekey`] removes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlotFilter {
    /// The slot at this index.
    Index(usize),
    /// Every slot of this kind (`password`, `keyfile`, `x25519`).
    Kind(String),
    /// Every slot with this label.
    Label(String),
    /// The recipient slot with this fingerprint.
    Recipient(String),
}

impl SlotFilter {
    /// Parse `3`, `kind:password`, `label:office` or `recipient:<fingerprint>`.
    pub fn parse(text: &str) -> Result<SlotFilter> {
        if let Ok(i) = text.parse::<usize>() {
            return Ok(SlotFilter::Index(i));
        }
        match text.split_once(':') {
            Some(("kind", k)) => Ok(SlotFilter::Kind(k.to_string())),
            Some(("label", l)) => Ok(SlotFilter::Label(l.to_string())),
            Some(("recipient", r)) => Ok(SlotFilter::Recipient(r.to_string())),
            _ => Err(VaultError::Invalid(format!("slot filter `{text}`: use an index, kind:K, label:L or recipient:FINGERPRINT"))),
        }
    }

    fn matches(&self, index: usize, raw: &Value, slot: Option<&Slot>) -> bool {
        match self {
            SlotFilter::Index(i) => *i == index,
            SlotFilter::Kind(k) => raw.get("kind").and_then(Value::as_str) == Some(k.as_str()),
            SlotFilter::Label(l) => slot.and_then(Slot::label) == Some(l.as_str()),
            SlotFilter::Recipient(fp) => matches!(slot, Some(Slot::X25519 { recipient, .. }) if recipient == fp),
        }
    }
}

/// Does `bytes` start like a vault?
pub fn is_vault(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
}

/// The parsed header.
struct Header {
    fixed: [u8; FIXED_LEN],
    cipher: Cipher,
    chunk_size: usize,
    raw_slots: Vec<Value>,
    slots: Vec<Slot>,
    typed: Vec<Option<Slot>>,
    /// Header bytes, fixed part and slot list included.
    len: usize,
}

impl Header {
    fn prefix(&self) -> &[u8] {
        &self.fixed[11..]
    }
}

fn fixed_header(cipher: Cipher, chunk_log2: u8, prefix: &[u8; NONCE_PREFIX_LEN]) -> [u8; FIXED_LEN] {
    let mut fixed = [0u8; FIXED_LEN];
    fixed[..8].copy_from_slice(MAGIC);
    fixed[8] = VERSION;
    fixed[9] = cipher.id();
    fixed[10] = chunk_log2;
    fixed[11..].copy_from_slice(prefix);
    fixed
}

fn read_exact_or<R: Read>(r: &mut R, buf: &mut [u8], short: VaultError) -> Result<()> {
    let n = fill(r, buf)?;
    if n < buf.len() { Err(short) } else { Ok(()) }
}

/// Read until `buf` is full or the stream ends; the count read.
fn fill<R: Read>(r: &mut R, buf: &mut [u8]) -> Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(n)
}

fn read_header<R: Read>(r: &mut R) -> Result<Header> {
    let mut fixed = [0u8; FIXED_LEN];
    let n = fill(r, &mut fixed)?;
    if n < MAGIC.len() || &fixed[..8] != MAGIC {
        return Err(VaultError::NotAVault);
    }
    if n < FIXED_LEN {
        return Err(VaultError::Malformed("the header is cut short".into()));
    }
    if fixed[8] != VERSION {
        return Err(VaultError::UnsupportedVersion(fixed[8]));
    }
    let cipher = Cipher::from_id(fixed[9])?;
    if !CHUNK_LOG2_RANGE.contains(&fixed[10]) {
        return Err(VaultError::Malformed(format!("chunk size 2^{} is out of range", fixed[10])));
    }
    let mut len_bytes = [0u8; 4];
    read_exact_or(r, &mut len_bytes, VaultError::Malformed("the header is cut short".into()))?;
    let slots_len = u32::from_le_bytes(len_bytes) as usize;
    if slots_len > MAX_SLOTS_JSON {
        return Err(VaultError::Limit(format!("slot list of {slots_len} bytes")));
    }
    let mut json = vec![0u8; slots_len];
    read_exact_or(r, &mut json, VaultError::Malformed("the slot list is cut short".into()))?;
    let raw_slots: Vec<Value> = serde_json::from_slice(&json).map_err(|e| VaultError::Malformed(format!("slot list: {e}")))?;
    if raw_slots.is_empty() || raw_slots.len() > MAX_SLOTS {
        return Err(VaultError::Malformed(format!("{} key slots (1–{MAX_SLOTS} allowed)", raw_slots.len())));
    }
    let (slots, typed) = slots::parse(&raw_slots);
    Ok(Header { fixed, cipher, chunk_size: 1usize << fixed[10], raw_slots, slots, typed, len: FIXED_LEN + 4 + slots_len })
}

fn write_header<W: Write + ?Sized>(w: &mut W, fixed: &[u8; FIXED_LEN], slots: &[Value]) -> Result<()> {
    if slots.is_empty() {
        return Err(VaultError::Invalid("a vault needs at least one key slot".into()));
    }
    if slots.len() > MAX_SLOTS {
        return Err(VaultError::Limit(format!("at most {MAX_SLOTS} key slots")));
    }
    let json = serde_json::to_vec(slots).map_err(|e| VaultError::Invalid(e.to_string()))?;
    if json.len() > MAX_SLOTS_JSON {
        return Err(VaultError::Limit("slot list too large".into()));
    }
    w.write_all(fixed)?;
    w.write_all(&(json.len() as u32).to_le_bytes())?;
    w.write_all(&json)?;
    Ok(())
}

/// The nonce of chunk `counter`: the header's prefix (all 19 bytes for XChaCha20, the first 7
/// for AES-GCM), the counter big-endian, and 1 for the last chunk or 0.
fn chunk_nonce(cipher: Cipher, prefix: &[u8], counter: u32, last: bool) -> Vec<u8> {
    let keep = cipher.nonce_len() - 5;
    let mut nonce = prefix[..keep].to_vec();
    nonce.extend_from_slice(&counter.to_be_bytes());
    nonce.push(u8::from(last));
    nonce
}

/// Seal everything `source` yields to `out`, under `locks`. `metadata` is encrypted with it.
///
/// # Errors
/// No lock, an unusable lock, no random source, or a failed write.
pub fn seal_stream<R: Read, W: Write + ?Sized>(source: R, out: &mut W, metadata: &Metadata, locks: &[Lock], options: &SealOptions) -> Result<()> {
    if locks.is_empty() {
        return Err(VaultError::Invalid("give at least one password, key file or recipient to encrypt with".into()));
    }
    if !CHUNK_LOG2_RANGE.contains(&options.chunk_log2) {
        return Err(VaultError::Invalid(format!("chunk size exponent must be in {}–{}", CHUNK_LOG2_RANGE.start(), CHUNK_LOG2_RANGE.end())));
    }
    let meta = serde_json::to_vec(metadata).map_err(|e| VaultError::Invalid(e.to_string()))?;
    if meta.len() > MAX_METADATA {
        return Err(VaultError::Limit("metadata too large".into()));
    }
    let dek = Zeroizing::new(random::bytes::<32>()?);
    let prefix = random::bytes::<NONCE_PREFIX_LEN>()?;
    let fixed = fixed_header(options.cipher, options.chunk_log2, &prefix);
    let slots = locks
        .iter()
        .map(|lock| {
            slots::seal(lock, options.cipher, &fixed, &dek).and_then(|s| serde_json::to_value(s).map_err(|e| VaultError::Invalid(e.to_string())))
        })
        .collect::<Result<Vec<Value>>>()?;
    write_header(out, &fixed, &slots)?;

    let key = Keyed::new(options.cipher, &dek);
    let chunk = 1usize << options.chunk_log2;
    let mut src = Cursor::new((meta.len() as u32).to_le_bytes()).chain(Cursor::new(meta)).chain(source);
    let mut cur = Zeroizing::new(vec![0u8; chunk]);
    let mut cur_len = fill(&mut src, &mut cur)?;
    let mut next = Zeroizing::new(vec![0u8; chunk]);
    let mut counter: u32 = 0;
    loop {
        let next_len = if cur_len == chunk { fill(&mut src, &mut next)? } else { 0 };
        let last = next_len == 0;
        let ct = key.seal(&chunk_nonce(options.cipher, &prefix, counter, last), &cur[..cur_len], &fixed)?;
        out.write_all(&ct)?;
        if last {
            return Ok(());
        }
        counter = counter.checked_add(1).ok_or_else(|| VaultError::Limit("too many chunks".into()))?;
        std::mem::swap(&mut cur, &mut next);
        cur_len = next_len;
    }
}

/// Seal `data` (see [`seal_stream`]).
///
/// # Errors
/// As [`seal_stream`].
pub fn seal(data: &[u8], metadata: &Metadata, locks: &[Lock], options: &SealOptions) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len() + data.len() / 2048 + 4096);
    seal_stream(data, &mut out, metadata, locks, options)?;
    Ok(out)
}

/// Splits the decrypted stream into the metadata block and the contents.
struct Unframer<'w, W: Write + ?Sized> {
    out: &'w mut W,
    head: Vec<u8>,
    meta: Option<Metadata>,
}

impl<W: Write + ?Sized> Unframer<'_, W> {
    fn push(&mut self, mut data: &[u8]) -> Result<()> {
        if self.meta.is_none() {
            if self.head.len() < 4 {
                let take = (4 - self.head.len()).min(data.len());
                self.head.extend_from_slice(&data[..take]);
                data = &data[take..];
            }
            if self.head.len() >= 4 {
                let want = u32::from_le_bytes([self.head[0], self.head[1], self.head[2], self.head[3]]) as usize;
                if want > MAX_METADATA {
                    return Err(VaultError::Limit("metadata too large".into()));
                }
                let have = self.head.len() - 4;
                let take = (want - have).min(data.len());
                self.head.extend_from_slice(&data[..take]);
                data = &data[take..];
                if self.head.len() - 4 == want {
                    let meta = serde_json::from_slice(&self.head[4..]).map_err(|e| VaultError::Malformed(format!("metadata: {e}")))?;
                    self.meta = Some(meta);
                }
            }
        }
        if !data.is_empty() {
            self.out.write_all(data)?;
        }
        Ok(())
    }
}

/// Open a vault from `source`, writing its contents to `out`; returns the metadata.
///
/// Each chunk is authenticated before it is written, but a file cut short or changed further on
/// fails only when that point is reached: callers writing to a file should write a temporary file
/// and keep it only on success, as the `inkvault` tool does.
///
/// # Errors
/// Not a vault, no matching credential, tampered or truncated contents, or a failed read or write.
pub fn open_stream<R: Read, W: Write + ?Sized>(mut source: R, out: &mut W, unlocks: &[Unlock<'_>]) -> Result<Metadata> {
    let header = read_header(&mut source)?;
    let dek = slots::open(&header.slots, header.cipher, &header.fixed, unlocks)?;
    let key = Keyed::new(header.cipher, &dek);
    let ct_chunk = header.chunk_size + TAG_LEN;
    let mut cur = vec![0u8; ct_chunk];
    let mut cur_len = fill(&mut source, &mut cur)?;
    let mut next = vec![0u8; ct_chunk];
    let mut counter: u32 = 0;
    let mut unframer = Unframer { out, head: Vec::new(), meta: None };
    loop {
        if cur_len <= TAG_LEN {
            return Err(VaultError::Truncated);
        }
        let next_len = if cur_len == ct_chunk { fill(&mut source, &mut next)? } else { 0 };
        let last = next_len == 0;
        let nonce = chunk_nonce(header.cipher, header.prefix(), counter, last);
        let plain = match key.open(&nonce, &cur[..cur_len], &header.fixed) {
            Some(p) => Zeroizing::new(p),
            // A middle chunk that authenticates as one: the chunks after it were cut off.
            None if last && key.open(&chunk_nonce(header.cipher, header.prefix(), counter, false), &cur[..cur_len], &header.fixed).is_some() => {
                return Err(VaultError::Truncated);
            }
            None => return Err(VaultError::Tampered),
        };
        unframer.push(&plain)?;
        if last {
            return unframer.meta.ok_or(VaultError::Truncated);
        }
        counter = counter.checked_add(1).ok_or_else(|| VaultError::Limit("too many chunks".into()))?;
        std::mem::swap(&mut cur, &mut next);
        cur_len = next_len;
    }
}

/// Open a vault held in memory (see [`open_stream`]).
///
/// # Errors
/// As [`open_stream`].
pub fn open(bytes: &[u8], unlocks: &[Unlock<'_>]) -> Result<Opened> {
    let mut data = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let metadata = open_stream(bytes, &mut *data, unlocks)?;
    Ok(Opened { metadata, data })
}

/// Describe a vault's header without opening it.
///
/// # Errors
/// Not a vault, or a damaged header.
pub fn inspect(bytes: &[u8]) -> Result<Info> {
    let mut cursor = Cursor::new(bytes);
    let header = read_header(&mut cursor)?;
    let slots = header
        .raw_slots
        .iter()
        .zip(&header.typed)
        .enumerate()
        .map(|(index, (raw, slot))| SlotInfo {
            index,
            kind: raw.get("kind").and_then(Value::as_str).unwrap_or("unknown").to_string(),
            label: slot.as_ref().and_then(Slot::label).map(str::to_string),
            detail: slot.as_ref().map_or_else(|| "not supported by this build".to_string(), Slot::detail),
        })
        .collect();
    Ok(Info { version: VERSION, cipher: header.cipher, chunk_size: header.chunk_size, slots, body_len: (bytes.len() - header.len) as u64 })
}

/// Change a vault's key slots: open it with `unlocks`, drop the slots `remove` matches, and add a
/// slot for each of `add`. The contents are copied unchanged (the content key stays the same, so
/// a removed credential that was copied before can still open old copies of the file).
///
/// # Errors
/// As [`open`] for the credentials; [`VaultError::Invalid`] if no slot would remain.
pub fn rekey(bytes: &[u8], unlocks: &[Unlock<'_>], add: &[Lock], remove: &[SlotFilter]) -> Result<Vec<u8>> {
    let mut cursor = Cursor::new(bytes);
    let header = read_header(&mut cursor)?;
    let dek = slots::open(&header.slots, header.cipher, &header.fixed, unlocks)?;
    let mut kept: Vec<Value> = header
        .raw_slots
        .iter()
        .zip(&header.typed)
        .enumerate()
        .filter(|(i, (raw, slot))| !remove.iter().any(|f| f.matches(*i, raw, slot.as_ref())))
        .map(|(_, (raw, _))| raw.clone())
        .collect();
    for lock in add {
        let slot = slots::seal(lock, header.cipher, &header.fixed, &dek)?;
        kept.push(serde_json::to_value(slot).map_err(|e| VaultError::Invalid(e.to_string()))?);
    }
    if kept.is_empty() {
        return Err(VaultError::Invalid("removing these slots would leave the vault with no way to open it".into()));
    }
    let mut out = Vec::with_capacity(bytes.len() + 1024);
    write_header(&mut out, &header.fixed, &kept)?;
    out.extend_from_slice(&bytes[header.len..]);
    Ok(out)
}

/// Every way this build can encrypt a file, for `inkvault methods` and `vault.methods`.
pub fn methods() -> Value {
    json!({
        "ciphers": Cipher::ALL.iter().map(|c| c.name()).collect::<Vec<_>>(),
        "locks": [
            {"kind": "password", "kdf": "argon2id", "strengths": ["interactive", "moderate", "sensitive"]},
            {"kind": "keyfile", "kdf": "hkdf-sha256"},
            {"kind": "x25519", "kdf": "hkdf-sha256", "recipient": RECIPIENT_PREFIX},
        ],
        "chunkSize": 1usize << DEFAULT_CHUNK_LOG2,
    })
}
