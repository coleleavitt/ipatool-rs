//! The jailbroken device of `decrypt-bootstrap` and of `decrypt --on-device`: its command line options, the device saved as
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
    /// Tunnel SSH to the device over USB with iproxy (kept until --device-host is given).
    #[arg(long)]
    device_usb: bool,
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
        if self.device_usb {
            config.usb = true;
        } else if self.device_host.is_some() {
            config.usb = false;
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
            && !self.device_usb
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
    let ssh_config = match &home {
        None => None,
        Some(home) => {
            let path = home.join(".ssh").join("config");
            match tokio::fs::read_to_string(&path).await {
                Ok(text) => Some(text),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                // Connecting without the user's Host settings would pick the wrong host,
                // port or key without a word.
                Err(error) => {
                    return Err(format!("failed to read {}: {error}", path.display()).into());
                }
            }
        }
    };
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

/// How `decrypt --on-device` runs: the app is uninstalled afterwards when this run
/// installed it, the device's family is added when the app does not support it (the output
/// is built from the unpatched source), and the decrypted IPA is verified.
fn options(verbose: bool) -> ondevice::Options {
    ondevice::Options {
        verbose,
        skip_app_extensions: false,
        patch_device_type: true,
        uninstall: ondevice::Uninstall::IfInstalled,
        verify: ondevice::Verify::Basic,
    }
}

/// Decrypts `input` on the device into `output`.
pub async fn decrypt_on_device(
    device: &DeviceConfig,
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
        options(out.is_verbose()),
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
