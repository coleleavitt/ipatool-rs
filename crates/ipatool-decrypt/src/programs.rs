//! The signed iOS programs pushed to the device, built by
//! `scripts/build-credential-tools.sh` (see `device/README.md`).

/// fairplay-decrypt's `credential.ios` (GPL-3.0-or-later).
pub(crate) const CREDENTIAL: &[u8] = include_bytes!("../device/credential.ios");
/// fairplay-decrypt's `driver.ios`.
pub(crate) const DRIVER: &[u8] = include_bytes!("../device/driver.ios");
/// fairplay-decrypt's `trigger.ios`.
pub(crate) const TRIGGER: &[u8] = include_bytes!("../device/trigger.ios");
/// ipadecrypt's `arcade-capture.ios` (fairplay-decrypt with ipadecrypt's patch).
pub(crate) const ARCADE_CAPTURE: &[u8] = include_bytes!("../device/arcade-capture.ios");
/// `credential.ios`'s static key table.
pub(crate) const STATIC_KEY_TABLE: &[u8] = include_bytes!("../device/static-key-table.bin");
/// `credential.ios`'s core4 word table.
pub(crate) const CORE4_WORD_TABLE: &[u8] = include_bytes!("../device/core4-word-table.bin");
/// ipadecrypt's on-device decryption helper (MIT).
pub(crate) const HELPER: &[u8] = include_bytes!("../device/ipadecrypt-helper-arm64");

/// One file of the mint bundle.
pub(crate) struct BundleFile {
    pub(crate) name: &'static str,
    pub(crate) data: &'static [u8],
    pub(crate) executable: bool,
}

/// The six files pushed for minting, in `retrieve.py`'s upload order (ipadecrypt
/// `bundleFiles`).
pub(crate) const MINT_BUNDLE: [BundleFile; 6] = [
    BundleFile {
        name: "credential.ios",
        data: CREDENTIAL,
        executable: true,
    },
    BundleFile {
        name: "driver.ios",
        data: DRIVER,
        executable: true,
    },
    BundleFile {
        name: "trigger.ios",
        data: TRIGGER,
        executable: true,
    },
    BundleFile {
        name: "arcade-capture.ios",
        data: ARCADE_CAPTURE,
        executable: true,
    },
    BundleFile {
        name: "static-key-table.bin",
        data: STATIC_KEY_TABLE,
        executable: false,
    },
    BundleFile {
        name: "core4-word-table.bin",
        data: CORE4_WORD_TABLE,
        executable: false,
    },
];

#[cfg(test)]
mod tests;
