//! The jailbroken device of `decrypt-bootstrap` and of `decrypt`'s on-device fallback
//! (behind the `decrypt` feature): its command line options, the device saved as
//! `device.json` in the state directory, and the SSH secrets, which are read from the
//! environment or asked for and never saved.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use clap::Args;
use ipatool_decrypt::ondevice;
use ipatool_decrypt::ssh::{DeviceConfig, Remote, Secret, Secrets};
use serde_json::json;

use crate::BoxError;
use crate::output::Output;

const DEVICE_FILE_NAME: &str = "device.json";
/// The SSH password, also given to `sudo` when the login is not root.
const PASSWORD_ENV: &str = "IPATOOL_DEVICE_PASSWORD";
/// The passphrase of an encrypted key file.
const KEY_PASSPHRASE_ENV: &str = "IPATOOL_DEVICE_KEY_PASSPHRASE";
/// The `sudo` password when the login used a key or the agent.
const SUDO_PASSWORD_ENV: &str = "IPATOOL_DEVICE_SUDO_PASSWORD";

/// Options that select the device; given ones replace the saved ones.
#[derive(Args, Clone, Default)]
#[expect(
    clippy::struct_field_names,
    reason = "the fields are the --device-* flags"
)]
pub struct DeviceArgs {
    /// SSH host of the jailbroken device: a name, an address or a `Host` of ~/.ssh/config.
    #[arg(long)]
    device_host: Option<String>,
    /// SSH port of the device (default 22, or 2222 locally with --device-usb).
    #[arg(long)]
    device_port: Option<u16>,
    /// SSH login on the device: root, or a user that can sudo (default root).
    #[arg(long)]
    device_user: Option<String>,
    /// SSH private key file (default: the identity files of ~/.ssh/config, else ~/.ssh/id_*).
    #[arg(long)]
    device_key: Option<PathBuf>,
    /// Tunnel SSH to the device over USB with iproxy.
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true", value_parser = crate::cobra::parse_bool)]
    device_usb: Option<bool>,
    /// UDID of the device: selects it over USB and is checked before minting.
    #[arg(long)]
    device_udid: Option<String>,
}

impl DeviceArgs {
    fn apply(&self, mut config: DeviceConfig) -> DeviceConfig {
        if let Some(host) = &self.device_host {
            host.clone_into(&mut config.host);
        }
        if let Some(port) = self.device_port {
            config.port = Some(port);
        }
        if let Some(user) = &self.device_user {
            config.user = Some(user.clone());
        }
        if let Some(key) = &self.device_key {
            config.identity_file = Some(key.clone());
        }
        if let Some(usb) = self.device_usb {
            config.usb = usb;
        }
        if let Some(udid) = &self.device_udid {
            config.udid = Some(udid.clone());
        }
        config
    }

    fn is_empty(&self) -> bool {
        self.device_host.is_none()
            && self.device_port.is_none()
            && self.device_user.is_none()
            && self.device_key.is_none()
            && self.device_usb.is_none()
            && self.device_udid.is_none()
    }
}

fn device_file(state: &Path) -> PathBuf {
    state.join(DEVICE_FILE_NAME)
}

/// The saved device with `args` applied.
pub fn resolve(args: &DeviceArgs, state: &Path) -> Result<DeviceConfig, BoxError> {
    let path = device_file(state);
    let saved = match std::fs::read(&path) {
        Ok(data) => serde_json::from_slice(&data)
            .map_err(|error| format!("failed to parse {}: {error}", path.display()))?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => DeviceConfig::default(),
        Err(error) => return Err(format!("failed to read {}: {error}", path.display()).into()),
    };
    Ok(args.apply(saved))
}

/// Saves the device when options changed it.
pub fn save(args: &DeviceArgs, state: &Path, config: &DeviceConfig) -> Result<(), BoxError> {
    if args.is_empty() {
        return Ok(());
    }
    let mut data = serde_json::to_vec_pretty(config)?;
    data.push(b'\n');
    write_private(&device_file(state), &data)
}

/// Writes `data` to `path` with owner-only permissions, replacing it atomically.
pub fn write_private(path: &Path, data: &[u8]) -> Result<(), BoxError> {
    use std::io::Write as _;
    let dir = path.parent().unwrap_or(Path::new("."));
    let mut builder = tempfile::Builder::new();
    builder.prefix(".ipatool-");
    #[cfg(unix)]
    builder.permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600));
    let mut file = builder
        .tempfile_in(dir)
        .map_err(|error| format!("failed to write {}: {error}", path.display()))?;
    file.write_all(data)
        .and_then(|()| file.as_file().sync_all())
        .map_err(|error| format!("failed to write {}: {error}", path.display()))?;
    file.persist(path)
        .map_err(|error| format!("failed to write {}: {}", path.display(), error.error))?;
    Ok(())
}

/// Secrets from the environment, else asked for once when interactive.
struct CliSecrets {
    interactive: bool,
    cache: Mutex<HashMap<(String, String), Option<String>>>,
}

impl Secrets for CliSecrets {
    fn get(&self, kind: Secret, label: &str) -> Option<String> {
        let (variable, prompt) = match kind {
            Secret::Password => (PASSWORD_ENV, format!("SSH password for {label}: ")),
            Secret::KeyPassphrase => (KEY_PASSPHRASE_ENV, format!("passphrase for {label}: ")),
            Secret::SudoPassword => (
                SUDO_PASSWORD_ENV,
                format!("sudo password for {label} on the device: "),
            ),
        };
        let mut cache = self.cache.lock().ok()?;
        cache
            .entry((variable.to_owned(), label.to_owned()))
            .or_insert_with(|| {
                std::env::var(variable)
                    .ok()
                    .or_else(|| {
                        (kind == Secret::SudoPassword)
                            .then(|| std::env::var(PASSWORD_ENV).ok())
                            .flatten()
                    })
                    .or_else(|| {
                        self.interactive
                            .then(|| crate::prompt::read_prompt(&prompt, true).ok())
                            .flatten()
                            .filter(|value| !value.is_empty())
                    })
            })
            .clone()
    }
}

/// Connects to the device, with `~/.ssh/config` applied.
pub async fn connect(config: &DeviceConfig, interactive: bool) -> Result<Remote, BoxError> {
    if !config.is_configured() {
        return Err("no device configured; pass --device-host or --device-usb (see `ipatool decrypt-bootstrap --help`)".into());
    }
    let home = std::env::home_dir();
    let ssh_config = home
        .as_ref()
        .and_then(|home| std::fs::read_to_string(home.join(".ssh").join("config")).ok());
    let endpoint = config.endpoint(ssh_config.as_deref(), home.as_deref())?;
    let secrets = Arc::new(CliSecrets {
        interactive,
        cache: Mutex::new(HashMap::new()),
    });
    let usb = config.usb.then_some(config.udid.as_deref());
    Ok(Remote::connect(&endpoint, usb, secrets).await?)
}

/// `ipatool` log lines for on-device progress.
pub struct OutputLog<'a>(pub &'a Output);

impl ondevice::Log for OutputLog<'_> {
    fn step(&self, message: &str) {
        self.0.message(message);
    }

    fn detail(&self, message: &str) {
        self.0.verbose(json!({}), message);
    }
}

/// `decrypt`'s on-device fallback options (ipadecrypt `decrypt` flags).
#[derive(Args, Clone, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent command line flags"
)]
pub struct OnDeviceArgs {
    /// Decrypt on the device even when the offline decryptor could; needs no credential.
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = crate::cobra::parse_bool)]
    pub on_device: bool,
    /// Never fall back to decrypting on the device.
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = crate::cobra::parse_bool)]
    pub no_on_device: bool,
    /// Uninstall the app from the device afterwards even when it was installed before.
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = crate::cobra::parse_bool)]
    force_uninstall: bool,
    /// Keep the app on the device afterwards even when this run installed it.
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = crate::cobra::parse_bool)]
    no_uninstall: bool,
    /// Add the device's family to the app's device families when the app does not support it.
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = crate::cobra::parse_bool)]
    patch_device_type: bool,
    /// Leave app extensions encrypted on the device.
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = crate::cobra::parse_bool)]
    skip_appex: bool,
    /// Do not verify the IPA the device decrypted.
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = crate::cobra::parse_bool)]
    no_verify: bool,
    /// Also compare the IPA the device decrypted with the source, byte by byte.
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = crate::cobra::parse_bool)]
    extra_verify: bool,
}

impl OnDeviceArgs {
    /// Rejects contradicting flags with ipadecrypt's messages.
    pub fn validate(&self) -> Result<(), BoxError> {
        if self.on_device && self.no_on_device {
            return Err(
                "--on-device and --no-on-device are mutually exclusive; pass at most one.".into(),
            );
        }
        if self.force_uninstall && self.no_uninstall {
            return Err(
                "--force-uninstall and --no-uninstall are mutually exclusive; pass at most one."
                    .into(),
            );
        }
        Ok(())
    }

    fn options(&self, verbose: bool) -> ondevice::Options {
        ondevice::Options {
            verbose,
            skip_app_extensions: self.skip_appex,
            patch_device_type: self.patch_device_type,
            uninstall: if self.force_uninstall {
                ondevice::Uninstall::Always
            } else if self.no_uninstall {
                ondevice::Uninstall::Never
            } else {
                ondevice::Uninstall::IfInstalled
            },
            verify: if self.no_verify {
                ondevice::Verify::Off
            } else if self.extra_verify {
                ondevice::Verify::Source
            } else {
                ondevice::Verify::Basic
            },
        }
    }
}

/// Decrypts `input` on the device into `output`.
pub async fn decrypt_on_device(
    device: &DeviceConfig,
    args: &OnDeviceArgs,
    input: &Path,
    output: &Path,
    interactive: bool,
    out: &Output,
) -> Result<(), BoxError> {
    if output.exists() {
        return Err(ipatool_decrypt::Error::OutputExists(output.to_path_buf()).into());
    }
    let (bundle_id, _) = ondevice::ipa::app_info(input)?;
    let remote = connect(device, interactive).await?;
    let result = ondevice::decrypt(
        &remote,
        input,
        &bundle_id,
        output,
        args.options(out.is_verbose()),
        &OutputLog(out),
    )
    .await;
    remote.close().await;
    let summary = result?;
    out.message(&summary.progress);
    out.info(json!({
        "output": output.display().to_string(),
        "decrypted": summary.images,
        "onDevice": true,
        "success": true,
    }));
    Ok(())
}
