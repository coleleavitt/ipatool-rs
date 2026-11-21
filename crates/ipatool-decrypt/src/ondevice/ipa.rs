//! The IPA side of on-device decryption (ipadecrypt `internal/pipeline`): reading the
//! app's identity, patching `Info.plist` so the device installs the app, assembling the
//! decrypted IPA from the source and the helper's Mach-Os, and verifying the result.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::BufWriter;
use std::path::Path;

use ipatool_appstore::IpaReader;
use plist::{Dictionary, Value};
use sha2::{Digest as _, Sha256};

use super::macho;

/// An IPA failure, with the message ipadecrypt uses.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The app supports none of the device's family (`ErrDeviceFamilyMismatch`).
    #[error("app supports device family {supported:?}, device is {device} ({})", device_family_name(*device))]
    DeviceFamilyMismatch {
        /// The app's `UIDeviceFamily`.
        supported: Vec<u64>,
        /// The device's family.
        device: u64,
    },
    /// Reading or writing failed.
    #[error("{context}: {source}")]
    Io {
        /// What was attempted.
        context: String,
        /// The underlying error.
        #[source]
        source: std::io::Error,
    },
    /// Anything else, with its message.
    #[error("{0}")]
    Other(String),
}

/// Result alias for this module.
pub type Result<T> = std::result::Result<T, Error>;

fn io_err(context: impl Into<String>) -> impl FnOnce(std::io::Error) -> Error {
    let context = context.into();
    move |source| Error::Io { context, source }
}

/// The name of a `UIDeviceFamily` value (`DeviceFamilyName`).
#[must_use]
pub fn device_family_name(family: u64) -> &'static str {
    match family {
        1 => "iPhone",
        2 => "iPad",
        3 => "Apple TV",
        4 => "Apple Watch",
        _ => "unknown",
    }
}

fn open(path: &Path) -> Result<IpaReader> {
    IpaReader::open(path).map_err(io_err(format!("open {}", path.display())))
}

fn read(reader: &IpaReader, name: &str) -> Result<Option<Vec<u8>>> {
    reader.read(name).map_err(io_err(format!("read {name}")))
}

/// `Payload/<name>.app/Info.plist` (`isMainAppInfoPlist`).
#[expect(
    clippy::case_sensitive_file_extension_comparisons,
    reason = "Go compares case-sensitively"
)]
fn is_main_info_plist(name: &str) -> bool {
    let parts: Vec<&str> = name.split('/').collect();
    parts.len() == 3
        && parts[0] == "Payload"
        && parts[1].ends_with(".app")
        && parts[2] == "Info.plist"
}

/// `Payload/<name>.app/Watch/...` (`isWatchPath`).
#[expect(
    clippy::case_sensitive_file_extension_comparisons,
    reason = "Go compares case-sensitively"
)]
fn is_watch_path(name: &str) -> bool {
    let parts: Vec<&str> = name.split('/').collect();
    parts.len() >= 3 && parts[0] == "Payload" && parts[1].ends_with(".app") && parts[2] == "Watch"
}

/// Inside an `.appex` bundle (`isAppExtPath`).
fn is_app_extension_path(name: &str) -> bool {
    name.contains(".appex/")
}

/// The members the helper's on-device zip leaves out (`isExcludedIPAEntry`): `FairPlay`
/// records, symbols, `iTunes` metadata and, unless `keep_watch`, the Watch app.
pub(crate) fn is_excluded(name: &str, keep_watch: bool) -> bool {
    let name = name.trim_end_matches('/');
    if matches!(
        name,
        "iTunesMetadata.plist" | "Payload/iTunesMetadata.plist" | "Payload/iTunesArtwork"
    ) || name == "Payload/META-INF"
        || name.starts_with("Payload/META-INF/")
    {
        return true;
    }
    name.split('/').skip(2).any(|segment| match segment {
        "Watch" | "WatchKitSupport2" => !keep_watch,
        "SC_Info" | "BCSymbolMaps" | "Symbols" => true,
        _ => segment.ends_with(".dSYM"),
    })
}

/// The main `Info.plist`: its member name and dictionary.
fn main_info(reader: &IpaReader) -> Result<Option<(String, Vec<u8>)>> {
    let Some(name) = reader
        .names()
        .into_iter()
        .find(|name| is_main_info_plist(name))
    else {
        return Ok(None);
    };
    let name = name.to_owned();
    let data = read(reader, &name)?.unwrap_or_default();
    Ok(Some((name, data)))
}

fn parse_dictionary(data: &[u8]) -> Option<Dictionary> {
    plist::from_bytes::<Value>(data).ok()?.into_dictionary()
}

fn string<'a>(info: &'a Dictionary, key: &str) -> &'a str {
    info.get(key).and_then(Value::as_string).unwrap_or_default()
}

/// The bundle identifier and version (short version, else bundle version) (`AppInfo`).
///
/// # Errors
/// If the IPA has no readable main `Info.plist` or it has no `CFBundleIdentifier`.
pub fn app_info(path: &Path) -> Result<(String, String)> {
    let reader = open(path)?;
    let (_, data) = main_info(&reader)?.ok_or_else(|| {
        Error::Other(format!("no Payload/*.app/Info.plist in {}", path.display()))
    })?;
    let info = parse_dictionary(&data)
        .ok_or_else(|| Error::Other("parse Info.plist: invalid plist".to_owned()))?;
    let mut version = string(&info, "CFBundleShortVersionString");
    if version.is_empty() {
        version = string(&info, "CFBundleVersion");
    }
    let bundle_id = string(&info, "CFBundleIdentifier");
    if bundle_id.is_empty() {
        return Err(Error::Other(
            "missing CFBundleIdentifier in Info.plist".to_owned(),
        ));
    }
    Ok((bundle_id.to_owned(), version.to_owned()))
}

/// Compares dotted versions numerically, missing parts as 0 (`cmpVer`).
pub(crate) fn compare_versions(a: &str, b: &str) -> std::cmp::Ordering {
    let parse = |version: &str| -> Vec<u64> {
        version
            .split('.')
            .map(|part| part.parse().unwrap_or(0))
            .collect()
    };
    let (a, b) = (parse(a), parse(b));
    let len = a.len().max(b.len());
    (0..len)
        .map(|i| {
            a.get(i)
                .copied()
                .unwrap_or(0)
                .cmp(&b.get(i).copied().unwrap_or(0))
        })
        .find(|ordering| ordering.is_ne())
        .unwrap_or(std::cmp::Ordering::Equal)
}

/// What [`patch_for_install`] changed (`PatchResult`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PatchResult {
    /// The `MinimumOSVersion` that was lowered to the device's version.
    pub previous_min_os: Option<String>,
    /// The number of `Watch/` members dropped.
    pub watch_removed: usize,
    /// The `UIDeviceFamily` before and after adding the device's family.
    pub device_family: Option<(Vec<u64>, Vec<u64>)>,
}

impl PatchResult {
    /// Whether anything changed, so the patched copy has to be installed.
    #[must_use]
    pub fn changed(&self) -> bool {
        self.previous_min_os.is_some() || self.watch_removed > 0 || self.device_family.is_some()
    }
}

fn device_families(value: Option<&Value>) -> Vec<u64> {
    value
        .and_then(Value::as_array)
        .map_or_else(Vec::new, |families| {
            families
                .iter()
                .filter_map(Value::as_unsigned_integer)
                .collect()
        })
}

/// Writes to `dst` a copy of `src` that the device installs (`PatchForInstall`): a
/// `MinimumOSVersion` above `ios_version` lowered to it, with `patch_device_type` the
/// device's family added to `UIDeviceFamily`, and the Watch app dropped. Nothing is
/// written when nothing changes. The decrypted output is assembled from the unpatched
/// source, so none of this reaches it (ipadecrypt #19).
///
/// # Errors
/// [`Error::DeviceFamilyMismatch`] before writing anything when the app does not support
/// the device and `patch_device_type` is off; I/O failures.
pub fn patch_for_install(
    src: &Path,
    dst: &Path,
    ios_version: &str,
    device_family: u64,
    patch_device_type: bool,
) -> Result<PatchResult> {
    let reader = open(src)?;
    let mut result = PatchResult::default();
    let mut replacements = BTreeMap::new();
    // An unparseable Info.plist is passed through, as ipadecrypt does.
    if let Some((name, data)) = main_info(&reader)?
        && let Some(mut info) = parse_dictionary(&data)
    {
        let mut dirty = false;
        let current = string(&info, "MinimumOSVersion").to_owned();
        if !current.is_empty() && compare_versions(&current, ios_version).is_gt() {
            info.insert(
                "MinimumOSVersion".to_owned(),
                Value::String(ios_version.to_owned()),
            );
            result.previous_min_os = Some(current);
            dirty = true;
        }
        let supported = device_families(info.get("UIDeviceFamily"));
        if device_family > 0 && !supported.is_empty() && !supported.contains(&device_family) {
            if !patch_device_type {
                return Err(Error::DeviceFamilyMismatch {
                    supported,
                    device: device_family,
                });
            }
            let mut expanded = supported.clone();
            expanded.push(device_family);
            info.insert(
                "UIDeviceFamily".to_owned(),
                Value::Array(
                    expanded
                        .iter()
                        .map(|&family| Value::Integer(family.into()))
                        .collect(),
                ),
            );
            result.device_family = Some((supported, expanded));
            dirty = true;
        }
        if dirty {
            let mut encoded = Vec::new();
            // Keep the plist's format.
            let written = if data.starts_with(b"bplist") {
                plist::to_writer_binary(&mut encoded, &Value::Dictionary(info))
            } else {
                plist::to_writer_xml(&mut encoded, &Value::Dictionary(info))
            };
            written.map_err(|error| Error::Other(format!("encode Info.plist: {error}")))?;
            replacements.insert(name, encoded);
        }
    }
    result.watch_removed = reader
        .names()
        .iter()
        .filter(|name| is_watch_path(name))
        .count();
    if !result.changed() {
        return Ok(result);
    }
    write_ipa(dst, |out| {
        reader.rewrite_with(out, &replacements, |name| !is_watch_path(name))
    })?;
    Ok(result)
}

/// Writes an IPA to `path` through `write`, removing it on failure.
fn write_ipa(
    path: &Path,
    write: impl FnOnce(&mut BufWriter<File>) -> std::io::Result<()>,
) -> Result<()> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent).map_err(io_err(format!("mkdir {}", parent.display())))?;
    }
    let result = (|| {
        let mut out = BufWriter::new(File::create(path)?);
        write(&mut out)?;
        out.into_inner()
            .map_err(std::io::IntoInnerError::into_error)?
            .sync_all()
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(path);
    }
    result.map_err(io_err(format!("write {}", path.display())))
}

/// The main executable's name and lowercase hex SHA-256 (`MainExecSHA256`).
///
/// # Errors
/// If the IPA has no main `Info.plist`, `CFBundleExecutable` or executable.
pub fn main_executable_sha256(path: &Path) -> Result<(String, String)> {
    let reader = open(path)?;
    let (name, data) = main_info(&reader)?.ok_or_else(|| {
        Error::Other(format!(
            "CFBundleExecutable not found in {}",
            path.display()
        ))
    })?;
    let info = parse_dictionary(&data)
        .ok_or_else(|| Error::Other("parse Info.plist: invalid plist".to_owned()))?;
    let executable = string(&info, "CFBundleExecutable");
    if executable.is_empty() {
        return Err(Error::Other(format!(
            "CFBundleExecutable not found in {}",
            path.display()
        )));
    }
    let app_dir = name.rsplit_once('/').map_or("", |(dir, _)| dir);
    let member = format!("{app_dir}/{executable}");
    let binary = read(&reader, &member)?
        .ok_or_else(|| Error::Other(format!("main exec {member} not found in IPA")))?;
    let digest = Sha256::digest(&binary);
    Ok((executable.to_owned(), crate::hex(&digest)))
}

/// Writes the decrypted IPA (`Assemble`): every member of `src` except the excluded ones,
/// with the helper's decrypted Mach-Os in place of the encrypted ones (and appended when
/// the source has no such member).
///
/// # Errors
/// If the source cannot be read or the output written.
pub fn assemble(
    src: &Path,
    dst: &Path,
    substitutes: &BTreeMap<String, Vec<u8>>,
    keep_watch: bool,
) -> Result<()> {
    let reader = open(src)?;
    let substitutes: BTreeMap<String, Vec<u8>> = substitutes
        .iter()
        .filter(|(name, _)| !is_excluded(name, keep_watch))
        .map(|(name, data)| (name.clone(), data.clone()))
        .collect();
    write_ipa(dst, |out| {
        reader.rewrite_with(out, &substitutes, |name| !is_excluded(name, keep_watch))
    })
}

/// One Mach-O that does not match its source (`VerifyMismatch`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mismatch {
    /// The member.
    pub name: String,
    /// Why.
    pub reason: String,
}

/// What [`verify`] found (`VerifyResult`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifyResult {
    /// Mach-Os scanned.
    pub scanned: usize,
    /// Mach-Os also compared with the source.
    pub compared: usize,
    /// Mach-Os with `cryptid != 0`.
    pub still_encrypted: Vec<String>,
    /// Mach-Os whose decrypted region is all zeros.
    pub all_zero_crypt: Vec<String>,
    /// Mach-Os that differ from the source outside the decrypted region.
    pub mismatches: Vec<Mismatch>,
    /// Mach-Os the source does not have.
    pub missing: Vec<String>,
    /// Mach-Os that did not parse.
    pub skipped: Vec<String>,
}

impl VerifyResult {
    /// No still-encrypted, zero-filled or mismatching Mach-O (`OK`).
    #[must_use]
    pub fn ok(&self) -> bool {
        self.still_encrypted.is_empty()
            && self.all_zero_crypt.is_empty()
            && self.mismatches.is_empty()
    }
}

/// Checks every Mach-O under `Payload/` of `output` (`Verify`): `cryptid` is 0 and the
/// decrypted region is not all zeros; with `source`, each also matches its source slice
/// except for the `cryptid` word and the decrypted region. With `skip_app_extensions`,
/// `.appex` members are ignored.
///
/// # Errors
/// If an IPA cannot be read.
pub fn verify(
    output: &Path,
    source: Option<&Path>,
    skip_app_extensions: bool,
) -> Result<VerifyResult> {
    let out = open(output)?;
    let src = source.map(open).transpose()?;
    let source_names: Option<std::collections::HashSet<&str>> =
        src.as_ref().map(|src| src.names().into_iter().collect());
    let mut result = VerifyResult::default();
    for name in out.names() {
        if !name.starts_with("Payload/")
            || name.ends_with('/')
            || (skip_app_extensions && is_app_extension_path(name))
        {
            continue;
        }
        let Some(data) = read(&out, name)?.filter(|data| macho::is_magic(data)) else {
            continue;
        };
        result.scanned += 1;
        match macho::has_cryptid(&data) {
            Err(_) => {
                result.skipped.push(name.to_owned());
                continue;
            }
            Ok(true) => {
                result.still_encrypted.push(name.to_owned());
                continue;
            }
            Ok(false) => {}
        }
        if let (Some(src), Some(names)) = (&src, &source_names) {
            if names.contains(name) {
                compare_with_source(src, name, &data, &mut result)?;
                continue;
            }
            result.missing.push(name.to_owned());
        }
        if crypt_zeroed(&data) {
            result.all_zero_crypt.push(name.to_owned());
        }
    }
    Ok(result)
}

/// Compares a decrypted member with its source member, recording the outcome.
fn compare_with_source(
    src: &IpaReader,
    name: &str,
    data: &[u8],
    result: &mut VerifyResult,
) -> Result<()> {
    let source = read(src, name)?.unwrap_or_default();
    // A source that is not a Mach-O is nothing FairPlay touches.
    if !macho::is_magic(&source) {
        return Ok(());
    }
    match compare_slice(data, &source) {
        Some(reason) => result.mismatches.push(Mismatch {
            name: name.to_owned(),
            reason,
        }),
        None => result.compared += 1,
    }
    Ok(())
}

/// Whether any slice's encrypted region is all zeros (`cryptZeroed`).
fn crypt_zeroed(data: &[u8]) -> bool {
    let Ok(slices) = macho::slices(data) else {
        return false;
    };
    slices.iter().any(|slice| {
        let bytes = &data[slice.offset..slice.offset + slice.size];
        let Ok(info) = macho::read_encryption_info(bytes) else {
            return false;
        };
        info.cryptsize != 0
            && slice.offset + info.cryptoff + info.cryptsize <= data.len()
            && bytes
                .get(info.cryptoff..info.cryptoff + info.cryptsize)
                .is_some_and(|region| region.iter().all(|&byte| byte == 0))
    })
}

/// Why `output` is not a decryption of `source`, or `None` when it is
/// (`compareMachOSlice`). A fat output must equal the source; a thin one is compared
/// with the source slice of its CPU type.
fn compare_slice(output: &[u8], source: &[u8]) -> Option<String> {
    let source = if macho::is_fat(output) {
        source
    } else {
        let slices = match macho::slices(output) {
            Ok(slices) => slices,
            Err(error) => return Some(format!("parse output: {error}")),
        };
        match macho::pick_slice(source, slices[0].cpu, slices[0].sub) {
            Ok(slice) => slice,
            Err(error) => return Some(format!("match source slice: {error}")),
        }
    };
    if output.len() != source.len() {
        return Some(format!(
            "size differs: output={} source={}",
            output.len(),
            source.len()
        ));
    }
    let info = match macho::read_encryption_info(source) {
        Ok(info) if info.cryptid != 0 => info,
        _ => {
            return (output != source).then(|| "output differs from unencrypted source".to_owned());
        }
    };
    let cryptid = info.cryptid_offset;
    let (start, end) = (info.cryptoff, info.cryptoff + info.cryptsize);
    if end > output.len() {
        return Some("crypt region exceeds file".to_owned());
    }
    if output[..cryptid] != source[..cryptid] {
        return Some("bytes before cryptid differ".to_owned());
    }
    if output[cryptid..cryptid + 4] != [0; 4] {
        return Some("cryptid not zeroed".to_owned());
    }
    if start < cryptid + 4 || output[cryptid + 4..start] != source[cryptid + 4..start] {
        return Some("load-commands between cryptid and cryptoff differ".to_owned());
    }
    if output[end..] != source[end..] {
        return Some("bytes after encrypted region differ (LINKEDIT/etc)".to_owned());
    }
    let region = &output[start..end];
    if region.iter().all(|&byte| byte == 0) {
        return Some("crypt region is all zeros (decrypt produced no plaintext)".to_owned());
    }
    if region == &source[start..end] {
        return Some(
            "crypt region byte-equal to source ciphertext (cryptid zeroed without decrypting)"
                .to_owned(),
        );
    }
    None
}
