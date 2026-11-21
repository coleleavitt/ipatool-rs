//! Offline `FairPlay` decryption of App Store IPAs.
//!
//! This crate is a port of EthanArbuckle/fairplay-decrypt (`core.py` and `decrypt.py`),
//! which is licensed under the GNU General Public License version 3 "or any later version".
//! This port is therefore licensed GPL-3.0-or-later (see the crate's `LICENSE`), unlike the
//! MIT workspace it lives in. It derives per-page keys from an account's 16-byte credential
//! and the app's SINF and SUPF records, decrypts the encrypted arm64 Mach-O pages and clears
//! `cryptid`.
//!
//! The device side ports londek/ipadecrypt (MIT): [`credmint`] mints the credential on a
//! jailbroken device with fairplay-decrypt's `credential-retrieval` programs (GPL-3), and
//! [`ondevice`] decrypts the apps the offline path cannot on the device itself. Both go
//! through [`ssh`].

mod core;
pub mod credmint;
mod error;
mod ipa;
pub mod ondevice;
mod programs;
pub mod ssh;
#[cfg(test)]
mod testutil;

/// Lowercase hex.
pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

pub use crate::core::{
    MachoInfo, arm64_encryption_infos, arm64_supf_record_offset, decrypt_binary, derive_work16,
};
pub use crate::error::{Error, Result};
pub use crate::ipa::{Summary, decrypt_ipa};
