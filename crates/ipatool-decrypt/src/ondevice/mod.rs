//! On-device decryption, the fallback for apps the offline decryptor cannot decrypt
//! (ipadecrypt `cmd/ipadecrypt/decrypt_device.go`): the IPA is installed on a jailbroken
//! device (`AppSync Unified` and `appinst`), ipadecrypt's helper spawns the app and dumps
//! its decrypted pages, and the decrypted IPA is assembled here from the unpatched
//! source and the helper's Mach-Os.

pub mod device;
pub mod events;
pub mod ipa;
mod macho;

use std::collections::BTreeMap;
use std::path::Path;

use crate::ssh::{self, Remote};

/// An on-device decryption failure.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// An SSH failure.
    #[error(transparent)]
    Ssh(#[from] ssh::Error),
    /// A device step failed.
    #[error(transparent)]
    Device(#[from] device::Error),
    /// An IPA step failed.
    #[error(transparent)]
    Ipa(#[from] ipa::Error),
    /// The device has no `appinst`.
    #[error("appinst not found on device - install AppSync Unified + appinst, then re-run")]
    AppinstMissing,
    /// The output did not verify.
    #[error("verification failed: {0}")]
    Verify(String),
    /// Anything else, with its message.
    #[error("{0}")]
    Other(String),
}

/// Result alias for on-device decryption.
pub type Result<T> = std::result::Result<T, Error>;

/// Whether the app is removed from the device afterwards.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Uninstall {
    /// When this run installed it (`decideUninstall`).
    #[default]
    IfInstalled,
    /// Always (`--force-uninstall`).
    Always,
    /// Never (`--no-uninstall`).
    Never,
}

impl Uninstall {
    /// `decideUninstall`.
    #[must_use]
    pub fn decide(self, installed_by_us: bool) -> bool {
        match self {
            Self::Always => true,
            Self::Never => false,
            Self::IfInstalled => installed_by_us,
        }
    }
}

/// How the output is verified.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Verify {
    /// Not at all (`--no-verify`).
    Off,
    /// `cryptid` and zero fill.
    #[default]
    Basic,
    /// Also byte-compared with the source (`--extra-verify`).
    Source,
}

/// Options of an on-device decryption.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// Pass `-v` to the helper.
    pub verbose: bool,
    /// Leave app extensions encrypted (`--skip-appex`).
    pub skip_app_extensions: bool,
    /// Add the device's family to `UIDeviceFamily` when the app lacks it.
    pub patch_device_type: bool,
    /// Whether to uninstall afterwards.
    pub uninstall: Uninstall,
    /// How to verify the output.
    pub verify: Verify,
}

/// Receives progress lines.
pub trait Log: Send + Sync {
    /// A milestone.
    fn step(&self, message: &str);
    /// A detail, such as a helper message.
    fn detail(&self, message: &str);
}

/// What an on-device decryption did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    /// The device probe.
    pub probe: device::Probe,
    /// The installed app's path.
    pub bundle_path: String,
    /// Whether this run installed the app.
    pub installed: bool,
    /// Whether the app was uninstalled afterwards.
    pub uninstalled: bool,
    /// The number of decrypted Mach-Os the helper returned.
    pub images: usize,
    /// The helper's image count.
    pub progress: String,
}

/// Whether an offline decryption failure is one the device may handle (ipadecrypt
/// `attemptOfflineDecrypt`): a missing Arcade credential, an output whose only problem is
/// binaries left encrypted, or any decryption failure except a credential of another
/// account. Filesystem failures and an existing output are not.
#[must_use]
pub fn offline_failure_needs_device(error: &crate::Error) -> bool {
    match error {
        crate::Error::NoArcadeCredential => true,
        crate::Error::Verify(verification) => {
            !verification.still_encrypted.is_empty() && verification.all_zero_crypt.is_empty()
        }
        crate::Error::Format(_) | crate::Error::Binary { .. } => {
            !error.to_string().contains("does not decode this SINF")
        }
        crate::Error::Io { .. } | crate::Error::OutputExists(_) => false,
    }
}

/// Decrypts `source` (the encrypted IPA of `bundle_id`) on the device into `output`
/// (`runDeviceDecrypt`). The output is removed on failure.
///
/// # Errors
/// If any step fails; the app is still uninstalled when that was decided.
pub async fn decrypt(
    remote: &Remote,
    source: &Path,
    bundle_id: &str,
    output: &Path,
    options: Options,
    log: &dyn Log,
) -> Result<Summary> {
    let probe = device::probe(remote).await?;
    log.step(&format!(
        "{} · iOS {} {} {} ({})",
        remote.user(),
        probe.ios_version,
        probe.arch,
        probe.model,
        probe.jailbreak
    ));
    // Every later step runs as root; fail early when sudo does not work.
    let sudo = remote.run_code("true", Some(ssh::RUN_TIMEOUT)).await?;
    if sudo.code != 0 {
        return Err(Error::Other(format!(
            "sudo as {} failed: exit {}: {}",
            remote.user(),
            sudo.code,
            String::from_utf8_lossy(&sudo.stderr).trim()
        )));
    }
    let patched = tempfile::Builder::new()
        .prefix("ipatool-ondevice-")
        .suffix(".ipa")
        .tempfile()
        .map_err(|error| Error::Other(format!("create temp ipa: {error}")))?
        .into_temp_path();
    let upload = if blocking({
        let (source, patched, probe) = (source.to_path_buf(), patched.to_path_buf(), probe.clone());
        move || patch_source(&source, &patched, &probe, options)
    })
    .await?
    .inspect(|messages| messages.iter().for_each(|message| log.step(message)))
    .is_some()
    {
        &*patched
    } else {
        source
    };
    let helper = device::ensure_helper(remote).await?;
    let appinst = device::locate_appinst(remote)
        .await?
        .ok_or(Error::AppinstMissing)?;
    let staging = format!(
        "{}/staging/{}",
        device::REMOTE_ROOT,
        upload
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("app.ipa")
    );
    let installed = device::find_installed(remote, bundle_id).await?;
    let result = ensure_installed(
        remote, installed, upload, &staging, &appinst, bundle_id, log,
    )
    .await;
    let _ = remote.remove(&staging).await;
    let (bundle_path, installed_by_us) = result?;
    let uninstall = options.uninstall.decide(installed_by_us);

    let decrypted = decrypt_installed(
        remote,
        &helper,
        bundle_id,
        &bundle_path,
        source,
        output,
        options,
        log,
    )
    .await;
    let mut uninstalled = false;
    if uninstall {
        match device::uninstall(remote, &bundle_path).await {
            Ok(()) => {
                uninstalled = true;
                log.step(&format!("uninstalled {bundle_id}"));
            }
            Err(error) => log.step(&format!("uninstall {bundle_id}: {error}")),
        }
    }
    let (images, progress) = decrypted?;
    Ok(Summary {
        probe,
        bundle_path,
        installed: installed_by_us,
        uninstalled,
        images,
        progress,
    })
}

/// Runs blocking IPA work off the async runtime.
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|error| Error::Other(format!("IPA task failed: {error}")))?
}

/// Writes the copy of `source` the device installs to `patched` (`patchSourceForDevice`).
/// Returns what changed, or `None` when the source installs as is.
fn patch_source(
    source: &Path,
    patched: &Path,
    probe: &device::Probe,
    options: Options,
) -> Result<Option<Vec<String>>> {
    let patch = ipa::patch_for_install(
        source,
        patched,
        &probe.ios_version,
        probe.device_family,
        options.patch_device_type,
    )?;
    if !patch.changed() {
        return Ok(None);
    }
    let mut messages = Vec::new();
    if let Some(previous) = &patch.previous_min_os {
        messages.push(format!(
            "MinimumOSVersion {previous} → {}",
            probe.ios_version
        ));
    }
    if let Some((before, after)) = &patch.device_family {
        messages.push(format!("UIDeviceFamily {before:?} → {after:?}"));
    }
    if patch.watch_removed > 0 {
        messages.push(format!("stripped {} Watch/ entries", patch.watch_removed));
    }
    Ok(Some(messages))
}

/// Makes sure the device has this build installed: an installed app with the same main
/// executable is used as is, else the IPA is uploaded and installed (`ensureInstalledBundle`).
/// Returns the bundle path and whether this run installed it.
async fn ensure_installed(
    remote: &Remote,
    installed: Option<(String, String)>,
    upload: &Path,
    staging: &str,
    appinst: &str,
    bundle_id: &str,
    log: &dyn Log,
) -> Result<(String, bool)> {
    if let Some((bundle_path, _)) = installed {
        let (executable, want) = blocking({
            let upload = upload.to_path_buf();
            move || Ok(ipa::main_executable_sha256(&upload)?)
        })
        .await?;
        let got = device::hash_file(remote, &format!("{bundle_path}/{executable}")).await?;
        if got == want {
            log.step(&format!("already installed → {bundle_path}"));
            return Ok((bundle_path, false));
        }
        let previous = device::installed_version(remote, &bundle_path)
            .await
            .unwrap_or_default();
        log.step(&format!(
            "installed app ({previous}) differs - replacing it"
        ));
    }
    log.step("uploading IPA to device");
    remote.upload(upload, staging, 0o644).await?;
    log.step("running appinst");
    device::install(remote, appinst, staging).await?;
    let (bundle_path, _) = device::find_installed(remote, bundle_id)
        .await?
        .ok_or_else(|| Error::Other("install reported success but bundle not found".to_owned()))?;
    log.step(&format!("installed → {bundle_path}"));
    Ok((bundle_path, true))
}

/// Runs the helper, assembles the output from the source and its Mach-Os, and verifies
/// it (`decryptInstalledBundle`). Returns the image count and the helper's summary.
async fn decrypt_installed(
    remote: &Remote,
    helper: &str,
    bundle_id: &str,
    bundle_path: &str,
    source: &Path,
    output: &Path,
    options: Options,
    log: &dyn Log,
) -> Result<(usize, String)> {
    let mut progress = events::Progress::default();
    let records: BTreeMap<String, Vec<u8>> = device::run_helper(
        remote,
        helper,
        bundle_id,
        bundle_path,
        options.verbose,
        options.skip_app_extensions,
        &mut |event| {
            let update = progress.handle(&event);
            if !update.note.is_empty() {
                log.detail(&update.note);
            }
            if !update.spin.is_empty() {
                log.detail(&update.spin);
            }
        },
    )
    .await?;
    let images = records.len();
    let (source, output_path) = (source.to_path_buf(), output.to_path_buf());
    blocking(move || {
        // The device cannot decrypt Watch binaries; they never run on the phone.
        ipa::assemble(&source, &output_path, &records, false)?;
        let checked = match options.verify {
            Verify::Off => Ok(()),
            Verify::Basic => verify_output(&output_path, None, options.skip_app_extensions),
            Verify::Source => {
                verify_output(&output_path, Some(&source), options.skip_app_extensions)
            }
        };
        if checked.is_err() {
            let _ = std::fs::remove_file(&output_path);
        }
        checked
    })
    .await?;
    Ok((images, progress.summary()))
}

fn verify_output(output: &Path, source: Option<&Path>, skip_app_extensions: bool) -> Result<()> {
    let result = ipa::verify(output, source, skip_app_extensions)?;
    if result.ok() {
        return Ok(());
    }
    let mut problems: Vec<String> = Vec::new();
    problems.extend(
        result
            .verification
            .still_encrypted
            .iter()
            .map(|name| format!("{name} still encrypted (cryptid != 0)")),
    );
    problems.extend(
        result
            .verification
            .all_zero_crypt
            .iter()
            .map(|name| format!("{name} crypt region all zeros")),
    );
    problems.extend(
        result
            .mismatches
            .iter()
            .map(|mismatch| format!("{} {}", mismatch.name, mismatch.reason)),
    );
    Err(Error::Verify(problems.join("; ")))
}

#[cfg(test)]
mod tests;
