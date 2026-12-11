//! `ipatool decrypt`: download (or read local IPAs) and decrypt one or more apps offline
//! with the account's 16-byte `FairPlay` credentials, or with `--on-device` on the
//! jailbroken device set up by `decrypt-bootstrap` (see [`crate::device`]).

use std::path::{Path, PathBuf};

use clap::Args;
use ipatool_appstore::StoreSession;
use ipatool_decrypt::ssh::DeviceConfig;
use ipatool_decrypt::{Credentials, Options};
use serde_json::json;

use crate::BoxError;
use crate::app::{AppRef, parse_app};
use crate::commerce::{self, DownloadRequest};
use crate::device::DeviceArgs;
use crate::output::Output;

pub(crate) const DEFAULT_CREDENTIAL_FILE_NAME: &str = "credential.bin";
/// The Arcade credential's file name, next to the standard credential (ipadecrypt stores
/// `<dsid>.arcade.bin` next to `<dsid>.bin`).
pub(crate) const DEFAULT_ARCADE_CREDENTIAL_FILE_NAME: &str = "credential.arcade.bin";

#[derive(Args, Clone)]
pub struct DecryptArgs {
    /// The apps: bundle identifiers, App Store IDs, App Store URLs or local .ipa files.
    #[arg(value_name = "APP", required = true)]
    targets: Vec<String>,
    /// Where to write: a directory, or a file path when there is one app. Defaults to the
    /// directory of a local .ipa, else the current directory.
    #[arg(short, long)]
    output: Option<PathBuf>,
    /// The 16-byte credential. Defaults to `credential.bin` in the ipatool state directory,
    /// then `./credential.bin`; an Arcade credential is read from `credential.arcade.bin`
    /// next to it when that file exists.
    #[arg(long)]
    credential: Option<PathBuf>,
    /// Version to download (one app only; defaults to the latest).
    #[arg(long)]
    external_version_id: Option<String>,
    /// Decrypt on the jailbroken device set up by `decrypt-bootstrap` instead of offline.
    #[arg(long)]
    on_device: bool,
    #[command(flatten, next_help_heading = "Device (decrypt --on-device)")]
    device: DeviceArgs,
}

/// What an IPA to decrypt is: a file already on disk, or an app to download first.
#[derive(Debug, PartialEq, Eq)]
enum Input {
    Local(PathBuf),
    Download(AppRef),
}

/// A local `.ipa` path (or any existing file), else an app as [`parse_app`] reads it.
fn parse_target(raw: &str) -> Result<Input, BoxError> {
    let path = Path::new(raw);
    if raw.to_lowercase().ends_with(".ipa") || path.is_file() {
        let metadata =
            std::fs::metadata(path).map_err(|error| format!("local IPA {raw}: {error}"))?;
        if metadata.is_dir() {
            return Err(format!("local IPA {raw} is a directory").into());
        }
        return Ok(Input::Local(path.to_path_buf()));
    }
    if raw.is_empty() {
        return Err("empty app name".into());
    }
    Ok(Input::Download(parse_app(raw)?))
}

/// The credential path: `--credential`, else `credential.bin` in the state directory, else
/// `./credential.bin`.
fn credential_path(explicit: Option<&Path>) -> Result<PathBuf, BoxError> {
    if let Some(path) = explicit {
        return Ok(path.to_path_buf());
    }
    let in_state = crate::state_dir()?.join(DEFAULT_CREDENTIAL_FILE_NAME);
    if in_state.is_file() {
        return Ok(in_state);
    }
    Ok(PathBuf::from(DEFAULT_CREDENTIAL_FILE_NAME))
}

async fn read_credential(path: &Path, label: &str) -> Result<Vec<u8>, BoxError> {
    tokio::fs::read(path)
        .await
        .map_err(|error| format!("failed to read {label} {}: {error}", path.display()).into())
}

/// The standard credential and, when `credential.arcade.bin` exists next to it, the
/// Arcade one.
async fn load_credentials(explicit: Option<&Path>) -> Result<Credentials, BoxError> {
    let standard_path = credential_path(explicit)?;
    let standard = read_credential(&standard_path, "credential").await?;
    let arcade_path = standard_path
        .parent()
        .unwrap_or(Path::new(""))
        .join(DEFAULT_ARCADE_CREDENTIAL_FILE_NAME);
    let arcade = if arcade_path.is_file() {
        Some(read_credential(&arcade_path, "Arcade credential").await?)
    } else {
        None
    };
    Ok(Credentials { standard, arcade })
}

/// The default output file name for an input: `<stem>.decrypted.ipa`.
fn default_output_name(input: &Path) -> String {
    let name = input
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("app.ipa");
    let stem = name.strip_suffix(".ipa").unwrap_or(name);
    format!("{stem}.decrypted.ipa")
}

/// `-o` as given, or the default name inside `-o` when it is a directory, else the
/// default name in `default_dir`.
fn output_path(output: Option<&Path>, input: &Path, default_dir: &Path) -> PathBuf {
    match output {
        None => default_dir.join(default_output_name(input)),
        Some(output) if output.is_dir() => output.join(default_output_name(input)),
        Some(output) => output.to_path_buf(),
    }
}

/// What every app of one run shares.
struct Run<'a> {
    args: &'a DecryptArgs,
    session: &'a StoreSession<'a>,
    interactive: bool,
    progress: Option<&'a str>,
    out: &'a Output,
    /// `None` with `--on-device`, which needs no credential.
    credentials: Option<Credentials>,
    device: DeviceConfig,
}

pub(crate) async fn run(
    args: &DecryptArgs,
    session: &StoreSession<'_>,
    interactive: bool,
    progress: Option<&str>,
    out: &Output,
) -> Result<(), BoxError> {
    let inputs = args
        .targets
        .iter()
        .map(|target| parse_target(target))
        .collect::<Result<Vec<_>, _>>()?;
    if inputs.len() > 1 {
        if args.external_version_id.is_some() {
            return Err("--external-version-id needs a single app".into());
        }
        if let Some(dir) = &args.output {
            std::fs::create_dir_all(dir)
                .map_err(|error| format!("failed to create {}: {error}", dir.display()))?;
        }
    }
    let device = crate::device::resolve(&args.device, &crate::state_dir()?)?;
    if args.on_device && !device.is_configured() {
        return Err(
            "--on-device needs a jailbroken device; set one up with `ipatool decrypt-bootstrap`"
                .into(),
        );
    }
    let credentials = if args.on_device {
        None
    } else {
        Some(load_credentials(args.credential.as_deref()).await?)
    };
    let run = Run {
        args,
        session,
        interactive,
        progress,
        out,
        credentials,
        device,
    };
    let total = inputs.len();
    let mut failed = Vec::new();
    for (input, target) in inputs.into_iter().zip(&args.targets) {
        if let Err(error) = run.one(input).await {
            if total == 1 {
                return Err(error);
            }
            let error: BoxError = format!("{target}: {error}").into();
            out.error(error.as_ref());
            failed.push(target.as_str());
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "{} of {total} apps failed: {}",
            failed.len(),
            failed.join(", ")
        )
        .into())
    }
}

impl Run<'_> {
    async fn one(&self, input: Input) -> Result<(), BoxError> {
        // Keep the temporary download directory alive until decryption finishes.
        let download_dir;
        let (input_path, default_dir) = match input {
            Input::Local(path) => {
                let dir = path.parent().unwrap_or(Path::new(".")).to_path_buf();
                (path, dir)
            }
            Input::Download(app) => {
                download_dir = tempfile::Builder::new()
                    .prefix("ipatool-decrypt-")
                    .tempdir()
                    .map_err(|error| format!("failed to create temporary directory: {error}"))?;
                let request = DownloadRequest {
                    app,
                    output: download_dir.path().to_string_lossy().into_owned(),
                    external_version_id: self.args.external_version_id.clone().unwrap_or_default(),
                    platform: None,
                };
                let (output, _purchased) = commerce::download_run(
                    &request,
                    self.session,
                    self.interactive,
                    self.progress,
                    self.out,
                )
                .await?;
                (
                    output.destination_path,
                    std::env::current_dir()
                        .map_err(|error| format!("failed to get the current directory: {error}"))?,
                )
            }
        };
        let output_path = output_path(self.args.output.as_deref(), &input_path, &default_dir);
        match &self.credentials {
            Some(credentials) => offline(&input_path, &output_path, credentials, self.out).await,
            None => {
                crate::device::decrypt_on_device(
                    &self.device,
                    &input_path,
                    &output_path,
                    self.interactive,
                    self.out,
                )
                .await
            }
        }
    }
}

/// Decrypts offline (app extensions included, the Watch app left out) and reports it.
async fn offline(
    input_path: &Path,
    output_path: &Path,
    credentials: &Credentials,
    out: &Output,
) -> Result<(), BoxError> {
    let (input, output, credentials) = (
        input_path.to_path_buf(),
        output_path.to_path_buf(),
        credentials.clone(),
    );
    // Decryption is CPU- and IO-bound; keep it off the async runtime thread.
    let summary = tokio::task::spawn_blocking(move || {
        ipatool_decrypt::decrypt_ipa(&input, &output, &credentials, Options::default())
    })
    .await
    .map_err(|error| format!("decryption task failed: {error}"))??;
    out.info(json!({
        "output": summary.output.display().to_string(),
        "decrypted": summary.binaries,
        "pages": summary.pages,
        "verified": summary.verified,
        "success": true,
    }));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets() {
        assert_eq!(
            parse_target("680819774").expect("id"),
            Input::Download(AppRef {
                app_id: 680_819_774,
                bundle_id: String::new()
            })
        );
        assert_eq!(
            parse_target("com.google.Chromecast").expect("bundle"),
            Input::Download(AppRef {
                app_id: 0,
                bundle_id: "com.google.Chromecast".into()
            })
        );
        let err = parse_target("missing-file.IPA").unwrap_err().to_string();
        assert!(err.starts_with("local IPA missing-file.IPA: "), "{err}");
        let dir = tempfile::tempdir().expect("temp dir");
        let ipa_dir = dir.path().join("x.ipa");
        std::fs::create_dir(&ipa_dir).expect("mkdir");
        assert_eq!(
            parse_target(ipa_dir.to_str().expect("utf-8"))
                .unwrap_err()
                .to_string(),
            format!("local IPA {} is a directory", ipa_dir.display())
        );
        let file = dir.path().join("app.zip");
        std::fs::write(&file, b"").expect("write");
        assert_eq!(
            parse_target(file.to_str().expect("utf-8")).expect("file"),
            Input::Local(file.clone())
        );
    }

    #[test]
    fn output_paths() {
        let dir = tempfile::tempdir().expect("temp dir");
        let input = Path::new("/in/App_1.0.ipa");
        assert_eq!(
            output_path(None, input, Path::new("/cwd")),
            Path::new("/cwd/App_1.0.decrypted.ipa")
        );
        assert_eq!(
            output_path(Some(dir.path()), input, Path::new("/cwd")),
            dir.path().join("App_1.0.decrypted.ipa")
        );
        assert_eq!(
            output_path(Some(Path::new("/out/x.ipa")), input, Path::new("/cwd")),
            Path::new("/out/x.ipa")
        );
    }

    #[tokio::test]
    async fn arcade_credential_is_read_next_to_the_credential() {
        let dir = tempfile::tempdir().expect("temp dir");
        let standard = dir.path().join("credential.bin");
        tokio::fs::write(&standard, [1; 16]).await.expect("write");
        let credentials = load_credentials(Some(&standard)).await.expect("load");
        assert_eq!(credentials.arcade, None);
        tokio::fs::write(dir.path().join("credential.arcade.bin"), [2; 16])
            .await
            .expect("write");
        let credentials = load_credentials(Some(&standard)).await.expect("load");
        assert_eq!(credentials.standard, [1; 16]);
        assert_eq!(credentials.arcade, Some(vec![2; 16]));
    }
}
