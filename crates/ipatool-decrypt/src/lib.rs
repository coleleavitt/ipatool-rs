//! Offline `FairPlay` decryption of App Store IPAs.
//!
//! This crate ports ipadecrypt's `internal/fairplay` (londek/ipadecrypt, MIT), itself a
//! Go port of EthanArbuckle/fairplay-decrypt (`core.py` and `decrypt.py`), which is
//! licensed under the GNU General Public License version 3 "or any later version". The
//! crate began as a port of the Python code, so it is licensed GPL-3.0-or-later (see the
//! crate's `LICENSE`, and `LICENSE-ipadecrypt` for the MIT notice), unlike the MIT
//! workspace it lives in.
//!
//! It derives per-page keys from an account's 16-byte credential (or its Arcade
//! credential, for Apple Arcade licenses) and the app's SINF and SUPF/SUPP records,
//! decrypts one ARM slice of each encrypted Mach-O (arm64, else arm64e, else `arm64_32`,
//! else 32-bit ARM), thins the binary to that slice and clears `cryptid`, then checks that
//! no binary in the output is left encrypted.
//!
//! The device side ports the rest of ipadecrypt: [`credmint`] mints the credential on a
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
mod verify;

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
    CREDENTIAL_SIZE, MachoInfo, arm_encryption_info, arm_supf_record_offset, credential_decodes,
    decrypt_binary, derive_work16, is_arcade_sinf, pclass_page_key_offset,
};
pub use crate::error::{Error, Result};
pub use crate::ipa::{Credentials, Options, Summary, decrypt_ipa};
pub use crate::verify::Verification;
