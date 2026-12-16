//! The operating system's secure random source. Sealing needs it (content keys, salts, nonces,
//! ephemeral keys); opening never does, so the web build can still decrypt.

use crate::error::{Result, VaultError};

/// Fill `buf` with secure random bytes.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn fill(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|e| VaultError::Random(e.to_string()))
}

/// The web build has no random source wired up, so it opens vaults but doesn't seal them.
#[cfg(target_arch = "wasm32")]
pub(crate) fn fill(_buf: &mut [u8]) -> Result<()> {
    Err(VaultError::Random("encrypting is not available in the web version; open the file in the desktop app".into()))
}

/// `N` secure random bytes.
pub(crate) fn bytes<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    fill(&mut out)?;
    Ok(out)
}
