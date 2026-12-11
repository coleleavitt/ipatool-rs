//! The saved device and its resolution to a host, port, login and key files, with
//! `Host` entries from `~/.ssh/config` (ipadecrypt #57).

use std::io::BufReader;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use ssh2_config::{ParseRule, SshConfig};

use super::DEFAULT_USB_PORT;

/// The jailbroken device to use, saved as `device.json` in the ipatool state directory
/// (ipadecrypt `config.Device`, without its password fields: secrets are never saved).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceConfig {
    /// A host name, an address, or a `Host` alias of `~/.ssh/config`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    /// The SSH port (default 22; 2222 for the local end of a USB tunnel).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// The SSH login (default: the `User` of `~/.ssh/config`, else `root`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// A private key file (default: the `IdentityFile`s of `~/.ssh/config`, else
    /// `~/.ssh/id_ed25519`, `id_ecdsa` and `id_rsa`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_file: Option<PathBuf>,
    /// Tunnel SSH over USB with `iproxy` instead of connecting to `host`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub usb: bool,
    /// The device's UDID: selects the USB device and is checked against the device the
    /// connection reaches before minting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udid: Option<String>,
}

/// Where to connect and how to log in, after defaults and `~/.ssh/config`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    /// The host to connect to.
    pub host: String,
    /// The port.
    pub port: u16,
    /// The login.
    pub user: String,
    /// Key files to try, in order.
    pub identity_files: Vec<PathBuf>,
    /// Whether the key files were configured, so a missing one is an error.
    pub explicit_identity: bool,
    /// The ssh-agent socket: `IdentityAgent` of `~/.ssh/config` (`none` for no agent),
    /// else `SSH_AUTH_SOCK`.
    pub agent: Option<PathBuf>,
}

impl DeviceConfig {
    /// Whether a device is configured (ipadecrypt `deviceConfigured`).
    #[must_use]
    pub fn is_configured(&self) -> bool {
        !self.host.is_empty() || self.usb
    }

    /// Resolves the device against `ssh_config` (the text of `~/.ssh/config`) and the
    /// defaults. Saved values win over `~/.ssh/config`; a USB device ignores it.
    ///
    /// # Errors
    /// If `ssh_config` does not parse.
    pub fn endpoint(
        &self,
        ssh_config: Option<&str>,
        home: Option<&Path>,
    ) -> Result<Endpoint, String> {
        let params = match ssh_config.filter(|_| !self.usb && !self.host.is_empty()) {
            Some(text) => {
                let mut config = SshConfig::default();
                if let Some(home) = home {
                    config = config.home_dir(home);
                }
                let config = config
                    .parse(
                        &mut BufReader::new(text.as_bytes()),
                        ParseRule::ALLOW_UNKNOWN_FIELDS | ParseRule::ALLOW_UNSUPPORTED_FIELDS,
                    )
                    .map_err(|error| format!("parse ~/.ssh/config: {error}"))?;
                Some(config.query(&self.host))
            }
            None => None,
        };
        let host = if self.usb {
            "127.0.0.1".to_owned()
        } else {
            params
                .as_ref()
                .and_then(|params| params.host_name.clone())
                .unwrap_or_else(|| self.host.clone())
        };
        let default_port = if self.usb { DEFAULT_USB_PORT } else { 22 };
        let port = self
            .port
            .or_else(|| params.as_ref().and_then(|params| params.port))
            .unwrap_or(default_port);
        let user = self
            .user
            .clone()
            .filter(|user| !user.is_empty())
            .or_else(|| params.as_ref().and_then(|params| params.user.clone()))
            .unwrap_or_else(|| "root".to_owned());
        let configured: Vec<PathBuf> = match &self.identity_file {
            Some(path) => vec![expand_user(path, home)],
            None => params
                .as_ref()
                .and_then(|params| params.identity_file.clone())
                .unwrap_or_default()
                .iter()
                .map(|path| expand_user(path, home))
                .collect(),
        };
        let agent = match params
            .as_ref()
            .and_then(|params| params.unsupported_fields.get("identityagent"))
            .and_then(|args| args.first())
        {
            Some(value) if value.eq_ignore_ascii_case("none") => None,
            Some(value) if value != "SSH_AUTH_SOCK" => Some(expand_user(Path::new(value), home)),
            _ => default_agent(),
        };
        let explicit_identity = !configured.is_empty();
        let identity_files = if explicit_identity {
            configured
        } else {
            home.map_or_else(Vec::new, |home| {
                ["id_ed25519", "id_ecdsa", "id_rsa"]
                    .iter()
                    .map(|name| home.join(".ssh").join(name))
                    .collect()
            })
        };
        Ok(Endpoint {
            host,
            port,
            user,
            identity_files,
            explicit_identity,
            agent,
        })
    }
}

/// `SSH_AUTH_SOCK`; on Windows the OpenSSH agent's pipe when it is unset.
pub(super) fn default_agent() -> Option<PathBuf> {
    let socket = std::env::var_os("SSH_AUTH_SOCK").map(PathBuf::from);
    #[cfg(windows)]
    let socket = socket.or_else(|| Some(PathBuf::from(r"\\.\pipe\openssh-ssh-agent")));
    socket
}

/// `~/...` against `home` (ipadecrypt `expandUser`).
fn expand_user(path: &Path, home: Option<&Path>) -> PathBuf {
    match (path.strip_prefix("~"), home) {
        (Ok(rest), Some(home)) => home.join(rest),
        _ => path.to_path_buf(),
    }
}
