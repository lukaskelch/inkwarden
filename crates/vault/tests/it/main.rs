//! Integration tests for the vault format: every way to seal opens again, and every way a file
//! can be changed, cut short or opened with the wrong key is refused.

use wordcraft_vault::{
    Cipher, Identity, Lock, Metadata, SealOptions, SlotFilter, Strength, Unlock, VaultError, generate_keyfile, inspect, is_vault, open, open_stream,
    rekey, seal, seal_stream,
};

/// Cheap Argon2 costs so the suite stays fast; the presets are exercised by the tool's tests.
const FAST: Strength = Strength::Custom { m_kib: 8 << 10, t: 1, p: 1 };

fn pw(password: &str) -> Lock {
    Lock::password(password).with_strength(FAST)
}

fn opts(cipher: Cipher, chunk_log2: u8) -> SealOptions {
    SealOptions { cipher, chunk_log2 }
}

fn sample(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 % 251) as u8).collect()
}

/// Offset where the encrypted contents start: fixed header (30) + length (4) + slot JSON.
fn body_start(sealed: &[u8]) -> usize {
    let len = u32::from_le_bytes([sealed[30], sealed[31], sealed[32], sealed[33]]) as usize;
    34 + len
}

#[test]
fn every_lock_kind_and_cipher_opens_what_it_sealed() {
    let id = Identity::generate().unwrap();
    let keyfile = generate_keyfile().unwrap();
    let data = sample(200_000);
    for cipher in Cipher::ALL {
        let locks = [pw("correct horse"), Lock::keyfile(keyfile.as_bytes()), Lock::recipient(id.recipient())];
        let sealed = seal(&data, &Metadata::named("dir/report.pdf"), &locks, &opts(cipher, 12)).unwrap();
        assert!(is_vault(&sealed));
        for unlock in [Unlock::Password("correct horse"), Unlock::Keyfile(keyfile.as_bytes()), Unlock::Identity(&id)] {
            let opened = open(&sealed, &[unlock]).unwrap();
            assert_eq!(&opened.data[..], &data[..], "{cipher:?} {unlock:?}");
            assert_eq!(opened.metadata.name.as_deref(), Some("report.pdf"));
        }
    }
}

#[test]
fn contents_on_and_off_chunk_boundaries_round_trip() {
    for len in [0, 1, 4095, 4096, 4097, 8192, 3 * 4096 - 10] {
        let data = sample(len);
        let sealed = seal(&data, &Metadata::default(), &[pw("x")], &opts(Cipher::Aes256Gcm, 12)).unwrap();
        assert_eq!(&open(&sealed, &[Unlock::Password("x")]).unwrap().data[..], &data[..], "len {len}");
    }
}

#[test]
fn streaming_and_in_memory_agree() {
    let data = sample(50_000);
    let mut sealed = Vec::new();
    seal_stream(&data[..], &mut sealed, &Metadata::named("a.txt"), &[pw("s")], &opts(Cipher::XChaCha20Poly1305, 12)).unwrap();
    let mut out = Vec::new();
    let meta = open_stream(&sealed[..], &mut out, &[Unlock::Password("s")]).unwrap();
    assert_eq!(out, data);
    assert_eq!(meta, Metadata::named("a.txt"));
}

#[test]
fn a_wrong_or_missing_credential_does_not_open() {
    let id = Identity::generate().unwrap();
    let other = Identity::generate().unwrap();
    let sealed = seal(b"secret", &Metadata::default(), &[pw("right"), Lock::recipient(id.recipient())], &SealOptions::default()).unwrap();
    assert_eq!(open(&sealed, &[Unlock::Password("wrong")]).unwrap_err(), VaultError::NoMatchingKey);
    assert_eq!(open(&sealed, &[Unlock::Identity(&other)]).unwrap_err(), VaultError::NoMatchingKey);
    assert_eq!(open(&sealed, &[Unlock::Keyfile(b"0123456789abcdef0123")]).unwrap_err(), VaultError::NoMatchingKey);
    assert_eq!(open(&sealed, &[]).unwrap_err(), VaultError::KeyRequired);
    // Several credentials: the one that fits is found among them.
    assert!(open(&sealed, &[Unlock::Password("wrong"), Unlock::Identity(&other), Unlock::Password("right")]).is_ok());
}

#[test]
fn the_password_never_appears_in_the_file() {
    let password = "a-very-recognisable-password";
    let sealed = seal(b"hello", &Metadata::default(), &[pw(password)], &SealOptions::default()).unwrap();
    assert!(!sealed.windows(password.len()).any(|w| w == password.as_bytes()));
    assert!(!sealed.windows(5).any(|w| w == b"hello"));
}

#[test]
fn a_changed_byte_anywhere_in_the_contents_is_detected() {
    let sealed = seal(&sample(20_000), &Metadata::default(), &[pw("p")], &opts(Cipher::XChaCha20Poly1305, 12)).unwrap();
    let start = body_start(&sealed);
    for at in [start, start + 5000, sealed.len() - 1] {
        let mut bad = sealed.clone();
        bad[at] ^= 1;
        assert_eq!(open(&bad, &[Unlock::Password("p")]).unwrap_err(), VaultError::Tampered, "byte {at}");
    }
}

#[test]
fn a_changed_fixed_header_no_longer_opens() {
    let sealed = seal(b"data", &Metadata::default(), &[pw("p")], &SealOptions::default()).unwrap();
    // The nonce prefix is bound into every slot and chunk.
    let mut bad = sealed.clone();
    bad[20] ^= 0x80;
    assert!(open(&bad, &[Unlock::Password("p")]).is_err());
}

#[test]
fn reordered_chunks_are_detected() {
    let sealed = seal(&sample(4096 * 3), &Metadata::default(), &[pw("p")], &opts(Cipher::Aes256Gcm, 12)).unwrap();
    let start = body_start(&sealed);
    let ct = 4096 + 16;
    let mut swapped = sealed.clone();
    let (a, b) = (start..start + ct, start + ct..start + 2 * ct);
    let first = sealed[a.clone()].to_vec();
    swapped[a].copy_from_slice(&sealed[b.clone()]);
    swapped[b].copy_from_slice(&first);
    assert_eq!(open(&swapped, &[Unlock::Password("p")]).unwrap_err(), VaultError::Tampered);
}

#[test]
fn a_file_cut_at_a_chunk_boundary_is_reported_as_truncated() {
    let sealed = seal(&sample(4096 * 4), &Metadata::default(), &[pw("p")], &opts(Cipher::XChaCha20Poly1305, 12)).unwrap();
    let start = body_start(&sealed);
    let cut = &sealed[..start + 2 * (4096 + 16)];
    assert_eq!(open(cut, &[Unlock::Password("p")]).unwrap_err(), VaultError::Truncated);
    let header_only = &sealed[..start];
    assert_eq!(open(header_only, &[Unlock::Password("p")]).unwrap_err(), VaultError::Truncated);
    let mid = &sealed[..start + 100];
    assert!(open(mid, &[Unlock::Password("p")]).is_err());
}

#[test]
fn rekey_swaps_credentials_without_touching_the_contents() {
    let data = sample(10_000);
    let sealed = seal(&data, &Metadata::default(), &[pw("old").with_label("first")], &SealOptions::default()).unwrap();
    let id = Identity::generate().unwrap();
    let changed =
        rekey(&sealed, &[Unlock::Password("old")], &[pw("new"), Lock::recipient(id.recipient())], &[SlotFilter::Label("first".into())]).unwrap();
    assert_eq!(&changed[body_start(&changed)..], &sealed[body_start(&sealed)..], "contents are copied, not re-encrypted");
    assert_eq!(open(&changed, &[Unlock::Password("old")]).unwrap_err(), VaultError::NoMatchingKey);
    assert_eq!(&open(&changed, &[Unlock::Password("new")]).unwrap().data[..], &data[..]);
    assert_eq!(&open(&changed, &[Unlock::Identity(&id)]).unwrap().data[..], &data[..]);
    let err =
        rekey(&changed, &[Unlock::Password("new")], &[], &[SlotFilter::Kind("password".into()), SlotFilter::Kind("x25519".into())]).unwrap_err();
    assert!(matches!(err, VaultError::Invalid(_)));
}

#[test]
fn inspect_lists_slots_without_opening() {
    let id = Identity::generate().unwrap();
    let sealed =
        seal(b"x", &Metadata::default(), &[pw("p").with_label("office"), Lock::recipient(id.recipient())], &opts(Cipher::Aes256Gcm, 16)).unwrap();
    let info = inspect(&sealed).unwrap();
    assert_eq!(info.cipher, Cipher::Aes256Gcm);
    assert_eq!(info.slots.iter().map(|s| s.kind.as_str()).collect::<Vec<_>>(), ["password", "x25519"]);
    assert_eq!(info.slots[0].label.as_deref(), Some("office"));
    assert!(info.slots[1].detail.contains(&id.recipient().fingerprint()));
}

#[test]
fn hostile_headers_are_refused_before_any_costly_work() {
    assert_eq!(open(b"PK\x03\x04 not a vault", &[Unlock::Password("p")]).unwrap_err(), VaultError::NotAVault);
    assert_eq!(open(b"INKV", &[Unlock::Password("p")]).unwrap_err(), VaultError::NotAVault);
    let sealed = seal(b"x", &Metadata::default(), &[pw("p")], &SealOptions::default()).unwrap();
    // A slot list claiming 4 GB.
    let mut huge = sealed.clone();
    huge[30..34].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(open(&huge, &[Unlock::Password("p")]).unwrap_err(), VaultError::Limit(_)));
    // A password slot asking for 4 TB of Argon2 memory: refused, not attempted.
    let start = body_start(&sealed);
    let json = std::str::from_utf8(&sealed[34..start]).unwrap();
    let hostile = json.replacen("\"m\":8192", "\"m\":4294967295", 1);
    assert_ne!(hostile, json);
    let mut bytes = sealed[..30].to_vec();
    bytes.extend_from_slice(&(hostile.len() as u32).to_le_bytes());
    bytes.extend_from_slice(hostile.as_bytes());
    bytes.extend_from_slice(&sealed[start..]);
    assert!(matches!(open(&bytes, &[Unlock::Password("p")]).unwrap_err(), VaultError::Limit(_)));
    // A newer version.
    let mut newer = sealed.clone();
    newer[8] = 2;
    assert_eq!(open(&newer, &[Unlock::Password("p")]).unwrap_err(), VaultError::UnsupportedVersion(2));
}

#[test]
fn sealing_needs_a_usable_lock() {
    assert!(matches!(seal(b"x", &Metadata::default(), &[], &SealOptions::default()), Err(VaultError::Invalid(_))));
    assert!(matches!(seal(b"x", &Metadata::default(), &[Lock::password("")], &SealOptions::default()), Err(VaultError::InvalidKey(_))));
    assert!(matches!(seal(b"x", &Metadata::default(), &[Lock::keyfile(b"short")], &SealOptions::default()), Err(VaultError::InvalidKey(_))));
    let weak = Lock::password("p").with_strength(Strength::Custom { m_kib: 64, t: 1, p: 1 });
    assert!(matches!(seal(b"x", &Metadata::default(), &[weak], &SealOptions::default()), Err(VaultError::Invalid(_))));
}

#[test]
fn every_recipient_of_a_shared_file_can_open_it() {
    let team: Vec<Identity> = (0..4).map(|_| Identity::generate().unwrap()).collect();
    let locks: Vec<Lock> = team.iter().map(|id| Lock::recipient(id.recipient())).collect();
    let sealed = seal(b"minutes", &Metadata::default(), &locks, &SealOptions::default()).unwrap();
    for id in &team {
        assert_eq!(&open(&sealed, &[Unlock::Identity(id)]).unwrap().data[..], b"minutes");
    }
}
