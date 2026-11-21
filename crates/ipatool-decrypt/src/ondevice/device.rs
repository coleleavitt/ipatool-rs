//! Device operations of the on-device fallback (ipadecrypt `internal/device/ops.go` and
//! `freya.go`) on an [`ssh::Remote`].

use std::time::Duration;

use sha2::{Digest as _, Sha256};

use super::events::{Event, Frames, parse_event};
use crate::programs::HELPER;
use crate::ssh::{self, Remote, shell_quote};

/// ipadecrypt's working directory on the device (`RemoteRoot`).
pub const REMOTE_ROOT: &str = "/var/mobile/Media/ipadecrypt";
const BUNDLE_ROOT: &str = "/var/containers/Bundle/Application/";

/// A device operation failure.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// An SSH failure.
    #[error(transparent)]
    Ssh(#[from] ssh::Error),
    /// A step failed; the message says which and how.
    #[error("{0}")]
    Failed(String),
}

/// Result alias for this module.
pub type Result<T> = std::result::Result<T, Error>;

fn failed(message: impl Into<String>) -> Error {
    Error::Failed(message.into())
}

/// What [`probe`] learned (`ProbeResult`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Probe {
    /// `sw_vers -productVersion`.
    pub ios_version: String,
    /// `arm64` or `arm64e`.
    pub arch: String,
    /// `hw.machine`, such as `iPhone10,2`.
    pub model: String,
    /// The `UIDeviceFamily` of the model: 1 iPhone/iPod, 2 iPad, 0 unknown.
    pub device_family: u64,
    /// The active jailbreak: `Dopamine`, `palera1n`, `rootless?` or `unknown`.
    pub jailbreak: String,
}

/// The active jailbreak from the `/var/jb` link target (`classifyJailbreak`).
pub(crate) fn classify_jailbreak(signature: &str) -> &'static str {
    let mut link = String::new();
    let mut var_jb = "";
    for token in signature.split_whitespace() {
        match token.split_once('=') {
            Some(("link", value)) => link = value.to_lowercase(),
            Some(("vjb", value)) => var_jb = value,
            _ => {}
        }
    }
    if link.contains("dopamine") || link.contains(".jbroot") {
        "Dopamine"
    } else if link.contains("palera1n") || link.contains("/jb-") {
        "palera1n"
    } else if var_jb == "1" {
        "rootless?"
    } else {
        "unknown"
    }
}

/// `deviceFamilyFromModel`.
pub(crate) fn device_family_from_model(model: &str) -> u64 {
    if model.starts_with("iPhone") || model.starts_with("iPod") {
        1
    } else if model.starts_with("iPad") {
        2
    } else {
        0
    }
}

/// Reads the iOS version, model, architecture and jailbreak (`Probe`). The architecture
/// is the `cpusubtype` byte of `/sbin/launchd`'s header, since `uname -m` always says
/// `arm64`.
///
/// # Errors
/// If the probe script fails.
pub async fn probe(remote: &Remote) -> Result<Probe> {
    const SCRIPT: &str = r#"sw_vers -productVersion 2>/dev/null || /usr/libexec/PlistBuddy -c 'Print :ProductVersion' /System/Library/CoreServices/SystemVersion.plist 2>/dev/null
(sysctl -n hw.machine 2>/dev/null || /usr/sbin/sysctl -n hw.machine 2>/dev/null || /var/jb/usr/sbin/sysctl -n hw.machine 2>/dev/null || sysctl hw.machine 2>/dev/null | sed 's/^hw.machine: *//' || true)
od -An -tx1 -j8 -N1 /sbin/launchd 2>/dev/null | tr -d ' \n'; echo
VJB=0; [ -e /var/jb ] && VJB=1
LINK=$(readlink /var/jb 2>/dev/null)
printf 'JB link=%s vjb=%s\n' "$LINK" "$VJB""#;
    let output = remote.exec(SCRIPT, Some(ssh::RUN_TIMEOUT)).await?;
    if output.code != 0 {
        return Err(failed(format!("probe (exit {})", output.code)));
    }
    Ok(parse_probe(&String::from_utf8_lossy(&output.stdout)))
}

pub(crate) fn parse_probe(stdout: &str) -> Probe {
    let lines: Vec<&str> = stdout.trim_end_matches('\n').split('\n').collect();
    let line = |index: usize| lines.get(index).map_or("", |line| line.trim());
    let model = line(1).to_owned();
    Probe {
        ios_version: line(0).to_owned(),
        arch: if line(2) == "02" { "arm64e" } else { "arm64" }.to_owned(),
        device_family: device_family_from_model(&model),
        jailbreak: lines
            .iter()
            .find_map(|line| line.trim().strip_prefix("JB "))
            .map_or("unknown", classify_jailbreak)
            .to_owned(),
        model,
    }
}

async fn exists(remote: &Remote, path: &str) -> bool {
    matches!(remote.size(path).await, Ok(Some(_)))
}

/// The `appinst` binary, or `None` (`LocateAppinst`).
///
/// # Errors
/// On an SSH failure.
pub async fn locate_appinst(remote: &Remote) -> Result<Option<String>> {
    let output = remote
        .exec(
            "command -v appinst 2>/dev/null || true",
            Some(ssh::RUN_TIMEOUT),
        )
        .await?;
    let found = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if !found.is_empty() {
        return Ok(Some(found));
    }
    for candidate in [
        "/usr/local/bin/appinst",
        "/var/jb/usr/bin/appinst",
        "/var/jb/usr/local/bin/appinst",
    ] {
        if exists(remote, candidate).await {
            return Ok(Some(candidate.to_owned()));
        }
    }
    Ok(None)
}

/// The `AppSync Unified` tweak, or `None` (`LocateAppSync`).
///
/// # Errors
/// On an SSH failure.
pub async fn locate_appsync(remote: &Remote) -> Result<Option<String>> {
    for candidate in [
        "/var/jb/Library/MobileSubstrate/DynamicLibraries/AppSyncUnified-installd.dylib",
        "/Library/MobileSubstrate/DynamicLibraries/AppSyncUnified-installd.dylib",
        "/var/jb/Library/MobileSubstrate/DynamicLibraries/AppSyncUnified.dylib",
        "/Library/MobileSubstrate/DynamicLibraries/AppSyncUnified.dylib",
    ] {
        if exists(remote, candidate).await {
            return Ok(Some(candidate.to_owned()));
        }
    }
    let output = remote
        .exec(
            "ls /Library/MobileSubstrate/DynamicLibraries/AppSyncUnified*.dylib /var/jb/Library/MobileSubstrate/DynamicLibraries/AppSyncUnified*.dylib 2>/dev/null | head -1",
            Some(ssh::RUN_TIMEOUT),
        )
        .await?;
    let found = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    Ok((!found.is_empty()).then_some(found))
}

/// Runs `command` as root, failing with its output on a non-zero exit.
async fn run_checked(
    remote: &Remote,
    what: &str,
    command: &str,
    timeout: Option<Duration>,
) -> Result<ssh::Output> {
    let output = remote.run_code(command, timeout).await?;
    if output.code != 0 {
        return Err(failed(format!(
            "{what} exit {}:\nstdout: {}\nstderr: {}",
            output.code,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(output)
}

/// Installs the uploaded IPA with `appinst` (`Install`).
///
/// # Errors
/// If `appinst` fails.
pub async fn install(remote: &Remote, appinst: &str, ipa: &str) -> Result<()> {
    run_checked(
        remote,
        "appinst",
        &format!("{} {}", shell_quote(appinst), shell_quote(ipa)),
        None,
    )
    .await?;
    Ok(())
}

/// Unregisters the app from `LaunchServices` and removes its bundle directory
/// (`Uninstall`); the data container stays.
///
/// # Errors
/// For a path outside the bundle root, or when a command fails.
pub async fn uninstall(remote: &Remote, bundle_path: &str) -> Result<()> {
    if !bundle_path.starts_with(BUNDLE_ROOT) {
        return Err(failed(format!(
            "refuse to uninstall: suspicious bundle path {bundle_path:?}"
        )));
    }
    let uuid_dir = bundle_path
        .rsplit_once('/')
        .map_or(bundle_path, |(dir, _)| dir);
    let command = format!(
        "uicache -u {} && rm -rf {}",
        shell_quote(bundle_path),
        shell_quote(uuid_dir)
    );
    run_checked(remote, "uninstall", &command, Some(ssh::RUN_TIMEOUT)).await?;
    Ok(())
}

/// The helper's path on the device, named by its SHA-256 (`EnsureHelper`).
#[must_use]
pub fn helper_path() -> String {
    let digest = Sha256::digest(HELPER);
    let hex = crate::hex(&digest[..6]);
    format!("{REMOTE_ROOT}/helpers/ipadecrypt-helper-arm64-{hex}.bin")
}

/// Uploads the helper unless that build is there already, and re-signs it on Freya
/// (`EnsureHelper`).
///
/// # Errors
/// If the upload or the Freya preparation fails.
pub async fn ensure_helper(remote: &Remote) -> Result<String> {
    let path = helper_path();
    if !exists(remote, &path).await {
        let helpers = format!("{REMOTE_ROOT}/helpers");
        remote.mkdir_all(&helpers).await?;
        remote
            .write_file(&path, HELPER, 0o755)
            .await
            .map_err(|error| failed(format!("upload helper: {error}")))?;
    }
    prepare_freya_helper(remote, &path).await?;
    Ok(path)
}

/// Freya's amfid kills the ad-hoc signed helper, so re-sign it with the jailbreak's
/// certificate keeping its entitlements (`prepareFreyaHelper`).
async fn prepare_freya_helper(remote: &Remote, helper: &str) -> Result<()> {
    const DETECT: &str = "if [ -x /usr/lib/suckmyd ] && [ -r /usr/share/jailbreak/signcert.p12 ] && command -v ldid >/dev/null 2>&1 && launchctl list suckmyd >/dev/null 2>&1; then printf freya; fi";
    let output = remote.run_code(DETECT, Some(ssh::RUN_TIMEOUT)).await?;
    if output.code != 0 {
        return Err(failed(format!(
            "detect Freya: exit {}: {}",
            output.code,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    if String::from_utf8_lossy(&output.stdout).trim() != "freya" {
        return Ok(());
    }
    let entitlements = format!("{helper}.entitlements.plist");
    let command = format!(
        "ldid -e {helper} > {entitlements} && ldid -K/usr/share/jailbreak/signcert.p12 -S{entitlements} {helper}",
        helper = shell_quote(helper),
        entitlements = shell_quote(&entitlements),
    );
    let output = remote.run_code(&command, Some(ssh::RUN_TIMEOUT)).await?;
    if output.code != 0 {
        return Err(failed(format!(
            "prepare helper for Freya: exit {}: {}",
            output.code,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

/// The SHA-256 of a device file, read as root with `sha256sum` or `shasum`
/// (`HashFile`).
///
/// # Errors
/// If no tool is found or hashing fails.
pub async fn hash_file(remote: &Remote, path: &str) -> Result<String> {
    let target = shell_quote(path);
    let command = format!(
        r#"for p in sha256sum /var/jb/usr/bin/sha256sum /usr/bin/sha256sum shasum /var/jb/usr/bin/shasum /usr/bin/shasum; do if command -v "$p" >/dev/null 2>&1; then case "$p" in *shasum) "$p" -a 256 {target} | cut -d" " -f1; exit 0;; *) "$p" {target} | cut -d" " -f1; exit 0;; esac; fi; done; exit 127"#
    );
    let output = remote.run_code(&command, Some(ssh::RUN_TIMEOUT)).await?;
    if output.code != 0 {
        return Err(failed(format!(
            "shasum exit {}: {}",
            output.code,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

async fn read_info_plist(remote: &Remote, path: &str) -> Result<plist::Dictionary> {
    let output = run_checked(
        remote,
        "read Info.plist",
        &format!("cat {}", shell_quote(path)),
        Some(ssh::RUN_TIMEOUT),
    )
    .await?;
    plist::from_bytes::<plist::Value>(&output.stdout)
        .ok()
        .and_then(plist::Value::into_dictionary)
        .ok_or_else(|| failed("parse Info.plist: invalid plist"))
}

/// The installed app's short version, else its bundle version (`InstalledVersion`).
///
/// # Errors
/// If the `Info.plist` cannot be read or has neither.
pub async fn installed_version(remote: &Remote, bundle_path: &str) -> Result<String> {
    let info = read_info_plist(remote, &format!("{bundle_path}/Info.plist")).await?;
    ["CFBundleShortVersionString", "CFBundleVersion"]
        .iter()
        .find_map(|key| {
            info.get(key)
                .and_then(plist::Value::as_string)
                .filter(|value| !value.is_empty())
        })
        .map(str::to_owned)
        .ok_or_else(|| failed("installed version not found"))
}

/// The installed `.app` whose `CFBundleIdentifier` equals `bundle_id` ignoring case, with
/// its identifier (`FindInstalledByBundleID`). `grep` finds candidates; each is parsed.
///
/// # Errors
/// If the search fails.
pub async fn find_installed(remote: &Remote, bundle_id: &str) -> Result<Option<(String, String)>> {
    let command = format!(
        "grep -laFi {} /var/containers/Bundle/Application/*/*.app/Info.plist 2>/dev/null",
        shell_quote(bundle_id)
    );
    let output = remote.run_code(&command, Some(ssh::RUN_TIMEOUT)).await?;
    if output.code != 0 && output.code != 1 {
        return Err(failed(format!(
            "find-by-bundle-id exit {}: {}",
            output.code,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let info_path = line.trim();
        let Some(bundle_path) = info_path.strip_suffix("/Info.plist") else {
            continue;
        };
        let Ok(info) = read_info_plist(remote, info_path).await else {
            continue;
        };
        let found = info
            .get("CFBundleIdentifier")
            .and_then(plist::Value::as_string)
            .unwrap_or_default();
        if found.eq_ignore_ascii_case(bundle_id) {
            return Ok(Some((bundle_path.to_owned(), found.to_owned())));
        }
    }
    Ok(None)
}

/// Runs the helper with no arguments, which prints its usage (`VerifyHelper`).
///
/// # Errors
/// If the helper does not answer with its usage.
pub async fn verify_helper(remote: &Remote, helper: &str) -> Result<()> {
    let output = remote
        .run_code(
            &format!("{} 2>&1 | head -1", shell_quote(helper)),
            Some(ssh::RUN_TIMEOUT),
        )
        .await?;
    let out = String::from_utf8_lossy(&output.stdout);
    if !out.contains("usage:") {
        return Err(failed(format!(
            "helper didn't respond with usage (got {:?})",
            out.trim()
        )));
    }
    Ok(())
}

/// Runs the helper on an installed app in `--execs-only` mode (`RunHelperExecs`):
/// decrypted Mach-Os stream on stdout as frames, `@evt` lines on stderr go to
/// `on_event`. The main app is decrypted through `SpringBoard` by `bundle_id`.
///
/// # Errors
/// On an SSH failure, malformed frames, or a non-zero helper exit.
pub async fn run_helper(
    remote: &Remote,
    helper: &str,
    bundle_id: &str,
    bundle_path: &str,
    verbose: bool,
    skip_app_extensions: bool,
    on_event: &mut (dyn FnMut(Event) + Send),
) -> Result<std::collections::BTreeMap<String, Vec<u8>>> {
    let command = format!(
        "{} {}decrypt --execs-only {}{} {}",
        shell_quote(helper),
        if verbose { "-v " } else { "" },
        if skip_app_extensions {
            "--skip-appex "
        } else {
            ""
        },
        shell_quote(bundle_id),
        shell_quote(bundle_path)
    );
    let mut frames = Frames::default();
    // Lines that are not events, for the error when the helper fails.
    let mut messages = Vec::new();
    let output = remote
        .run_stream(&command, &mut frames, &mut |line| match parse_event(line) {
            Some(event) => on_event(event),
            None => messages.push(line.to_owned()),
        })
        .await
        .map_err(|error| failed(format!("helper run: {error}")))?;
    if output.code != 0 {
        let tail = messages.len().saturating_sub(10);
        return Err(failed(format!(
            "helper exit {}: {}",
            output.code,
            messages[tail..].join("; ")
        )));
    }
    frames
        .finish()
        .map_err(|error| failed(format!("helper run: {error}")))?;
    Ok(frames.records)
}
