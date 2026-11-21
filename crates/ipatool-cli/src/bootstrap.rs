//! `ipatool decrypt-bootstrap` (behind the `decrypt` feature): mints the account's
//! `FairPlay` credential on a jailbroken device over SSH and checks the device for the
//! on-device fallback (ipadecrypt `bootstrap` steps 2 and 3).

use std::path::Path;

use clap::Args;
use ipatool_decrypt::credmint::{self, Kind};
use ipatool_decrypt::ondevice::device;
use ipatool_decrypt::ssh::{DeviceConfig, Remote};
use serde_json::json;

use crate::BoxError;
use crate::decrypt::{DEFAULT_ARCADE_CREDENTIAL_FILE_NAME, DEFAULT_CREDENTIAL_FILE_NAME};
use crate::device::{self as cli_device, DeviceArgs};
use crate::output::Output;

#[derive(Args, Clone)]
pub struct BootstrapArgs {
    #[command(flatten)]
    device: DeviceArgs,
    /// Mint again even when a credential is already saved.
    #[arg(long, num_args = 0..=1, require_equals = true, default_missing_value = "true", default_value = "false", value_parser = crate::cobra::parse_bool)]
    remint: bool,
}

/// Mints and saves the credentials, then checks the fallback's prerequisites.
pub async fn run(
    args: &BootstrapArgs,
    dsid: Option<u64>,
    state: &Path,
    interactive: bool,
    out: &Output,
) -> Result<(), BoxError> {
    let config = cli_device::resolve(&args.device, state)?;
    let remote = cli_device::connect(&config, interactive).await?;
    cli_device::save(&args.device, state, &config)?;
    out.message(&format!("connected to the device as {}", remote.user()));
    let result = bootstrap(args, &config, &remote, dsid, state, out).await;
    remote.close().await;
    result
}

async fn bootstrap(
    args: &BootstrapArgs,
    config: &DeviceConfig,
    remote: &Remote,
    dsid: Option<u64>,
    state: &Path,
    out: &Output,
) -> Result<(), BoxError> {
    let credential_path = state.join(DEFAULT_CREDENTIAL_FILE_NAME);
    let arcade_path = state.join(DEFAULT_ARCADE_CREDENTIAL_FILE_NAME);
    if dsid.is_none() {
        out.message("no account is logged in; minting from any installed App Store app (log in with `ipatool auth login` to pick one of your account's apps)");
    }
    let mut arcade = None;
    if credential_path.is_file() && !args.remint {
        out.message("credential already saved; pass --remint to replace it");
    } else {
        let udid = config.udid.as_deref();
        let credential = credmint::mint(remote, Kind::Standard, dsid, udid)
            .await
            .map_err(|error| format!("mint failed: {error}"))?;
        cli_device::write_private(&credential_path, &credential)?;
        out.message("credential minted and saved");
        // Only Apple Arcade apps need the Arcade credential, so it never fails bootstrap.
        match credmint::mint(remote, Kind::Arcade, dsid, udid).await {
            Ok(credential) => {
                cli_device::write_private(&arcade_path, &credential)?;
                out.message("Apple Arcade credential minted and saved");
                arcade = Some(arcade_path.display().to_string());
            }
            Err(credmint::Error::NoArcadeApp) => out.message(
                "no Apple Arcade app from this Apple ID is installed; skipped the Arcade credential (install one and re-run with --remint to mint it)",
            ),
            Err(error) => out.message(&format!(
                "Arcade credential mint failed: {error}; regular App Store apps are unaffected"
            )),
        }
    }
    let ready = check_fallback(remote, out).await;
    out.info(json!({
        "credential": credential_path.display().to_string(),
        "arcadeCredential": arcade,
        "onDeviceReady": ready,
        "success": true,
    }));
    Ok(())
}

/// Checks `AppSync Unified`, `appinst` and the helper (ipadecrypt
/// `verifyDeviceDecryptReady`). Best effort: offline decryption works without them.
async fn check_fallback(remote: &Remote, out: &Output) -> bool {
    let mut missing = Vec::new();
    match device::locate_appsync(remote).await {
        Ok(Some(path)) => out.message(&format!("AppSync Unified → {path}")),
        Ok(None) => missing.push("AppSync Unified not found".to_owned()),
        Err(error) => missing.push(format!("AppSync Unified - {error}")),
    }
    match device::locate_appinst(remote).await {
        Ok(Some(path)) => out.message(&format!("appinst → {path}")),
        Ok(None) => missing.push("appinst not found".to_owned()),
        Err(error) => missing.push(format!("appinst - {error}")),
    }
    match device::ensure_helper(remote).await {
        Ok(helper) => match device::verify_helper(remote, &helper).await {
            Ok(()) => out.message(&format!("helper ready at {helper}")),
            Err(error) => missing.push(format!("helper verify failed: {error}")),
        },
        Err(error) => missing.push(format!("helper upload failed: {error}")),
    }
    for problem in &missing {
        out.message(problem);
    }
    if !missing.is_empty() {
        out.message(&format!(
            "on-device fallback not ready ({} issue(s)); apps that can't be decrypted offline will fail until it's fixed",
            missing.len()
        ));
    }
    missing.is_empty()
}
