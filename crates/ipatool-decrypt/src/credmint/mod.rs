//! Minting the reusable 16-byte `FairPlay` account credential on a jailbroken device
//! (ipadecrypt `internal/credmint`, a port of fairplay-decrypt's `retrieve.py`).
//!
//! The device programs are uploaded to a fresh temporary directory, `fairplayd` is
//! restarted, an observer watches it while a trigger launches an installed app the
//! account owns, and `credential.ios` derives the credential from what it saw. For an
//! Apple Arcade app the observer snapshots three buffers instead and the credential is
//! searched for on this machine. Everything is removed from the device afterwards.

mod arcade;
mod sinf;

use std::time::Duration;

use crate::programs::MINT_BUNDLE;
use crate::ssh::{self, Remote, shell_quote};

/// The `FairPlay` file `arcade-capture.ios` looks for in `fairplayd`'s `IOKit` calls
/// (`retrieve.py` `SIDO_PATH`).
const SIDO_PATH: &str = "/private/var/mobile/Library/FairPlay/iTunes_Control/iTunes/IC-Info.sido";

/// A minting failure.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// An SSH or device command failure.
    #[error(transparent)]
    Ssh(#[from] ssh::Error),
    /// A step failed; the message names it.
    #[error("{context}: {source}")]
    Step {
        /// The step.
        context: String,
        /// Why.
        #[source]
        source: Box<Error>,
    },
    /// The device has no Apple Arcade app of the account (ipadecrypt `ErrNoArcadeApp`).
    #[error("no installed Apple Arcade app has a supported license for this Apple ID")]
    NoArcadeApp,
    /// Anything else, with its message.
    #[error("{0}")]
    Other(String),
}

/// Result alias for minting.
pub type Result<T> = std::result::Result<T, Error>;

trait Context<T> {
    fn context(self, context: impl Into<String>) -> Result<T>;
}

impl<T, E: Into<Error>> Context<T> for std::result::Result<T, E> {
    fn context(self, context: impl Into<String>) -> Result<T> {
        self.map_err(|error| Error::Step {
            context: context.into(),
            source: Box::new(error.into()),
        })
    }
}

fn other(message: impl Into<String>) -> Error {
    Error::Other(message.into())
}

/// Which credential to mint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// The credential of regular App Store apps.
    Standard,
    /// The credential of Apple Arcade apps.
    Arcade,
}

/// Mints a credential on the device behind `remote` (ipadecrypt `credmint.Mint`). The
/// device must be signed in to the account and have an App Store app it owns (for
/// [`Kind::Arcade`], an Arcade app) installed. `dsid` restricts the trigger app to
/// licenses of that account; `udid` makes sure the connection reached that device.
///
/// # Errors
/// If any step fails; [`Error::NoArcadeApp`] when an Arcade credential has no app.
pub async fn mint(
    remote: &Remote,
    kind: Kind,
    dsid: Option<u64>,
    udid: Option<&str>,
) -> Result<[u8; 16]> {
    let mut device = Device::setup(remote).await?;
    let result = mint_in(&mut device, kind, dsid, udid).await;
    device.cleanup().await;
    result
}

async fn mint_in(
    device: &mut Device<'_>,
    kind: Kind,
    dsid: Option<u64>,
    udid: Option<&str>,
) -> Result<[u8; 16]> {
    for file in &MINT_BUNDLE {
        device
            .write_file(file.name, file.data, file.executable)
            .await
            .context(format!("push {}", file.name))?;
    }
    device.prepare_freya().await?;
    let program = device.path("credential.ios")?;
    verify_device(device, &program, udid).await?;
    // The SINF `user` atom is the low 32 bits of the account DSID.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the SINF holds the low 32 bits"
    )]
    let account_filter = dsid.map(|dsid| (dsid as u32).to_be_bytes());
    let app = trigger_app(device, account_filter, kind).await?;
    sinf::valid_license(&app.sinf).map_err(|error| other(format!("installed license: {error}")))?;
    let daemon_image = match kind {
        Kind::Arcade => Some(fairplayd_image(device).await?),
        Kind::Standard => None,
    };
    let license_path = device.write_file("license.sinf", &app.sinf, false).await?;
    let installed_executable = format!("{}/{}", app.bundle, app.executable);
    device.stop_remote(&installed_executable).await;
    device
        .run(&format!(
            "cp -R {} {}",
            shell_quote(&app.bundle),
            shell_quote(&device.trigger_dir)
        ))
        .await
        .context("stage trigger app")?;
    let bundle_name = app.bundle.rsplit('/').next().unwrap_or(&app.bundle);
    let executable = format!("{}/{bundle_name}/{}", device.trigger_dir, app.executable);
    let trigger = Trigger {
        program: device.path("trigger.ios")?,
        executable,
        installed_executable,
    };
    let pid = restart_fairplayd(device).await?;
    let credential = match daemon_image {
        Some(image) => capture_arcade_credential(device, pid, &trigger, &app.sinf, &image).await?,
        None => retrieve_credential(device, &program, pid, &license_path, &trigger).await?,
    };
    credential.try_into().map_err(|credential: Vec<u8>| {
        other(format!(
            "device returned a {}-byte credential, expected 16",
            credential.len()
        ))
    })
}

/// The trigger program, the staged copy of the app it launches, and the installed app.
struct Trigger {
    program: String,
    executable: String,
    installed_executable: String,
}

/// Observes `fairplayd`'s uid-layer while the trigger app launches, then derives the
/// regular credential from it on the device (ipadecrypt `retrieveCredential`).
async fn retrieve_credential(
    device: &Device<'_>,
    program: &str,
    pid: u32,
    license_path: &str,
    trigger: &Trigger,
) -> Result<Vec<u8>> {
    let uid_layer = device.path("uid-layer.bin")?;
    observe_uid_layer(device, program, pid, &uid_layer, trigger, None).await?;
    let credential_path = device.path("credential.bin")?;
    let retrieve = format!(
        "{} retrieve {} {} {}",
        device.credential_command(program),
        shell_quote(license_path),
        shell_quote(&uid_layer),
        shell_quote(&credential_path)
    );
    device.run(&retrieve).await.context("retrieve credential")?;
    Ok(device.remote.read_file(&credential_path).await?)
}

/// Snapshots the buffers `fairplayd` writes while the Arcade trigger app launches and
/// recovers the Arcade credential from them here (ipadecrypt `captureArcadeCredential`).
async fn capture_arcade_credential(
    device: &Device<'_>,
    pid: u32,
    trigger: &Trigger,
    sinf: &[u8],
    image: &[u8],
) -> Result<Vec<u8>> {
    let program = device.path("arcade-capture.ios")?;
    let prefix = device.path("arcade")?;
    observe_uid_layer(device, &program, pid, &prefix, trigger, Some(SIDO_PATH)).await?;
    let mut blocks: [Vec<u8>; 3] = Default::default();
    for (index, block) in blocks.iter_mut().enumerate() {
        *block = device
            .remote
            .read_file(&format!("{prefix}.block{}", index + 1))
            .await?;
    }
    let sinf = sinf.to_vec();
    let image = image.to_vec();
    // The search tries up to millions of candidates; keep it off the async runtime.
    let credential =
        tokio::task::spawn_blocking(move || arcade::credential(&blocks, &sinf, &image))
            .await
            .map_err(|error| other(format!("Arcade credential search failed: {error}")))?
            .map_err(other)?;
    Ok(credential.to_vec())
}

/// Reads the device's `FairPlay` identity and, with a UDID, checks it is that device
/// (ipadecrypt `verifyDevice`).
async fn verify_device(device: &Device<'_>, program: &str, udid: Option<&str>) -> Result<()> {
    let actual_path = device.path("device-udid.bin")?;
    device
        .run(&format!(
            "{} device-udid {}",
            device.credential_command(program),
            shell_quote(&actual_path)
        ))
        .await
        .context("read device identity")?;
    let Some(udid) = udid.filter(|udid| !udid.is_empty()) else {
        return Ok(());
    };
    let want = sinf::fairplay_device_id(udid).map_err(other)?;
    let got = device.remote.read_file(&actual_path).await?;
    if got != want {
        return Err(other(
            "the SSH connection is pointed at a different device than the configured UDID",
        ));
    }
    Ok(())
}

/// An installed app picked to trigger `FairPlay`.
struct TriggerApp {
    bundle: String,
    executable: String,
    sinf: Vec<u8>,
}

/// The first installed App Store app (by license path) with a supported license of the
/// account and kind, preferring one whose executable name has no space (ipadecrypt
/// `triggerApp`, `retrieve.py` `trigger_app`).
async fn trigger_app(
    device: &Device<'_>,
    account_filter: Option<[u8; 4]>,
    kind: Kind,
) -> Result<TriggerApp> {
    let listing = device
        .run("find /var/containers/Bundle/Application -type f -path '*/SC_Info/*.sinf' -print0")
        .await
        .context("scan installed apps")?;
    let mut paths: Vec<&[u8]> = listing
        .split(|&byte| byte == 0)
        .filter(|path| !path.is_empty() && !path.ends_with(b".v4.sinf"))
        .collect();
    paths.sort_unstable();
    let mut fallback = None;
    for raw in paths {
        let sinf_path = String::from_utf8_lossy(raw).into_owned();
        let Some(bundle) = parent(&sinf_path).and_then(parent) else {
            continue;
        };
        #[expect(
            clippy::case_sensitive_file_extension_comparisons,
            reason = "retrieve.py compares case-sensitively"
        )]
        if !bundle.ends_with(".app") {
            continue;
        }
        let Ok(sinf) = device.remote.read_file(&sinf_path).await else {
            continue;
        };
        if sinf.len() > sinf::MAX_SINF_BYTES || !sinf::supported_sinf(&sinf) {
            continue;
        }
        if let Some(filter) = account_filter
            && sinf::sinf_field(&sinf, *b"user").ok() != Some(filter.as_slice())
        {
            continue;
        }
        if sinf::is_arcade(&sinf) != (kind == Kind::Arcade) {
            continue;
        }
        let Some(executable) = bundle_executable(device, bundle).await else {
            continue;
        };
        let app = TriggerApp {
            bundle: bundle.to_owned(),
            executable,
            sinf,
        };
        if !app.executable.contains(' ') {
            return Ok(app);
        }
        fallback.get_or_insert(app);
    }
    if let Some(app) = fallback {
        return Ok(app);
    }
    Err(match (kind, account_filter) {
        (Kind::Arcade, _) => Error::NoArcadeApp,
        (Kind::Standard, Some(_)) => other(
            "no installed App Store app has a supported license for this Apple ID; please install an app from the App Store using this Apple ID and retry",
        ),
        (Kind::Standard, None) => other(
            "no installed App Store app has a supported license; install an app bought with this Apple ID and retry",
        ),
    })
}

/// `CFBundleExecutable` of the installed app, when it is a plain file name.
async fn bundle_executable(device: &Device<'_>, bundle: &str) -> Option<String> {
    let info = device
        .remote
        .read_file(&format!("{bundle}/Info.plist"))
        .await
        .ok()?;
    let info: plist::Dictionary = plist::from_bytes(&info).ok()?;
    let executable = info.get("CFBundleExecutable")?.as_string()?;
    (!executable.is_empty() && executable != "." && executable != ".." && !executable.contains('/'))
        .then(|| executable.to_owned())
}

/// `path.Dir` for the absolute paths `find` prints.
fn parent(path: &str) -> Option<&str> {
    path.rsplit_once('/').map(|(parent, _)| parent)
}

/// The pid and executable of the one running `fairplayd` (any `fairplayd.*` variant)
/// (ipadecrypt `fairplaydProcess`).
async fn fairplayd_process(device: &Device<'_>) -> Result<(u32, String)> {
    let listing = device.processes().await?;
    let found: Vec<(u32, String)> = listing
        .into_iter()
        .filter(|(_, comm)| {
            let base = comm.rsplit('/').next().unwrap_or(comm);
            base.split('.').next() == Some("fairplayd")
        })
        .collect();
    match found.as_slice() {
        [one] => Ok(one.clone()),
        _ => Err(other(format!(
            "expected one fairplayd process, found {}",
            found.len()
        ))),
    }
}

/// The running `fairplayd` executable, which holds the tables the Arcade search needs
/// (ipadecrypt `fairplaydImage`).
async fn fairplayd_image(device: &Device<'_>) -> Result<Vec<u8>> {
    let (_, comm) = fairplayd_process(device).await?;
    let path = if comm.starts_with('/') {
        comm
    } else {
        format!("/usr/sbin/{}", comm.rsplit('/').next().unwrap_or(&comm))
    };
    device
        .remote
        .read_file(&path)
        .await
        .context("read fairplayd")
}

/// Terminates `fairplayd` and waits up to ten seconds for launchd to start a new one
/// (ipadecrypt `restartFairplayd`).
async fn restart_fairplayd(device: &Device<'_>) -> Result<u32> {
    let (previous, _) = fairplayd_process(device).await?;
    device
        .run(&format!("kill -TERM {previous}"))
        .await
        .context("restart fairplayd")?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < deadline {
        if let Ok((current, _)) = fairplayd_process(device).await
            && current != previous
        {
            return Ok(current);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err(other("fairplayd did not restart"))
}

/// Starts the observer, fires the trigger once it is ready and waits for the observer
/// to finish. With `sido` the observer is `arcade-capture.ios`, which writes
/// `<output>.block1..3`. A trigger exit status of 3 asks for a direct launch of the app
/// instead (ipadecrypt `observeUIDLayer`).
async fn observe_uid_layer(
    device: &Device<'_>,
    program: &str,
    pid: u32,
    output: &str,
    trigger: &Trigger,
    sido: Option<&str>,
) -> Result<()> {
    let arguments = match sido {
        Some(sido) => format!("{pid} {} {} 90", shell_quote(sido), shell_quote(output)),
        None => format!("observe-uid-layer {pid} {} 90", shell_quote(output)),
    };
    let command = format!("{} {arguments}", device.credential_command(program));
    let mut observer = device.remote.start(&command, "observing FairPlay ").await?;
    let mut direct = None;
    let result = async {
        observer
            .wait_ready(Duration::from_secs(15))
            .await
            .context("FairPlay observer")?;
        let trigger_command = format!(
            "{} {}",
            shell_quote(&trigger.program),
            shell_quote(&trigger.executable)
        );
        let triggered = device
            .remote
            .run_code(&trigger_command, Some(Duration::from_secs(15)))
            .await
            .context("FairPlay trigger")?;
        match triggered.code {
            0 => {}
            3 => {
                direct = Some(
                    device
                        .remote
                        .start(&shell_quote(&trigger.executable), "")
                        .await
                        .context("direct launch")?,
                );
            }
            code => {
                return Err(other(format!(
                    "FairPlay trigger failed (exit {code}): {}",
                    String::from_utf8_lossy(&triggered.stderr).trim()
                )));
            }
        }
        observer
            .wait(Duration::from_secs(100))
            .await
            .context("FairPlay observation failed")
    }
    .await;
    device.stop_remote(&trigger.program).await;
    device.stop_remote(&trigger.installed_executable).await;
    if let Some(direct) = direct {
        device.stop_remote(&trigger.executable).await;
        direct.stop().await;
    }
    if observer.running() {
        device.stop_remote(program).await;
        // Only to let it exit: a terminated observer exits non-zero, and `result` already
        // holds the outcome.
        observer.wait(Duration::from_secs(10)).await.ok();
    }
    result
}

/// `ps -e -o pid,comm` lines as (pid, comm); comm may contain spaces (ipadecrypt
/// `splitProcessLine`).
fn parse_processes(listing: &[u8]) -> Vec<(u32, String)> {
    String::from_utf8_lossy(listing)
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            let (pid, rest) = line.split_once(char::is_whitespace)?;
            Some((pid.parse().ok()?, rest.trim().to_owned()))
        })
        .collect()
}

/// The mint's working state on the device (ipadecrypt `sshDevice`).
struct Device<'a> {
    remote: &'a Remote,
    ps: String,
    dir: String,
    trigger_dir: String,
    freya: bool,
}

/// Eight random bytes as hex (ipadecrypt `randomToken`).
fn random_token() -> Result<String> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|error| other(format!("random token: {error}")))?;
    Ok(crate::hex(&bytes))
}

impl<'a> Device<'a> {
    /// Resolves the jailbreak's real temporary directory (`RootHide` exposes it through
    /// `jbroot`) and creates the work directories (ipadecrypt `setup`).
    async fn setup(remote: &'a Remote) -> Result<Self> {
        let out = remote
            .run("if command -v jbroot >/dev/null 2>&1; then jbroot /var/tmp; fi")
            .await?;
        let temporary = String::from_utf8_lossy(&out).trim().to_owned();
        let (temporary, ps) = if temporary.is_empty() {
            ("/var/tmp".to_owned(), "ps")
        } else if temporary.starts_with('/') {
            (temporary, "/rootfs/bin/ps")
        } else {
            return Err(other("jbroot returned a non-absolute temporary directory"));
        };
        let device = Self {
            remote,
            ps: ps.to_owned(),
            dir: format!("{temporary}/fp-retrieve-{}", random_token()?),
            trigger_dir: format!("{temporary}/fp-trigger-{}", random_token()?),
            freya: false,
        };
        device
            .run(&format!("umask 077; mkdir {}", shell_quote(&device.dir)))
            .await?;
        // The bundle is uploaded over SFTP, which runs as the SSH login.
        if !remote.is_root() {
            device
                .run(&format!(
                    "chown {} {}",
                    shell_quote(remote.user()),
                    shell_quote(&device.dir)
                ))
                .await?;
        }
        device
            .run(&format!(
                "mkdir -m 755 {}",
                shell_quote(&device.trigger_dir)
            ))
            .await?;
        Ok(device)
    }

    async fn run(&self, command: &str) -> Result<Vec<u8>> {
        Ok(self.remote.run(command).await?)
    }

    /// `name` in the work directory, for names of `[A-Za-z0-9_.-]` only.
    fn path(&self, name: &str) -> Result<String> {
        let valid = !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'));
        if !valid {
            return Err(other(format!("invalid remote filename {name:?}")));
        }
        Ok(format!("{}/{name}", self.dir))
    }

    async fn write_file(&self, name: &str, data: &[u8], executable: bool) -> Result<String> {
        let remote = self.path(name)?;
        let mode = if executable { 0o700 } else { 0o600 };
        self.remote.write_file(&remote, data, mode).await?;
        Ok(remote)
    }

    async fn processes(&self) -> Result<Vec<(u32, String)>> {
        let listing = self
            .run(&format!("{} -e -o pid,comm", shell_quote(&self.ps)))
            .await?;
        Ok(parse_processes(&listing))
    }

    /// Sends SIGTERM to every process running `executable` (ipadecrypt `stopRemote`).
    async fn stop_remote(&self, executable: &str) {
        let Ok(processes) = self.processes().await else {
            return;
        };
        for (pid, _) in processes.iter().filter(|(_, comm)| comm == executable) {
            // Best effort: the process may have exited since the listing.
            self.run(&format!("kill -TERM {pid}")).await.ok();
        }
    }

    /// Freya's amfid can kill ad-hoc signed programs, so re-sign them with the
    /// jailbreak's certificate, keeping their entitlements (ipadecrypt `prepareFreya`).
    async fn prepare_freya(&mut self) -> Result<()> {
        const DETECT: &str = "if [ -x /usr/lib/suckmyd ] && [ -r /usr/share/jailbreak/signcert.p12 ] && command -v ldid >/dev/null 2>&1 && launchctl list suckmyd >/dev/null 2>&1; then printf freya; fi";
        let out = self.run(DETECT).await.context("detect Freya")?;
        if out != b"freya" {
            return Ok(());
        }
        for name in [
            "credential.ios",
            "driver.ios",
            "trigger.ios",
            "arcade-capture.ios",
        ] {
            let program = self.path(name)?;
            let entitlements = self.path(&format!("{name}.entitlements.plist"))?;
            let command = format!(
                "ldid -e {program} > {entitlements} && ldid -K/usr/share/jailbreak/signcert.p12 -S{entitlements} {program}",
                program = shell_quote(&program),
                entitlements = shell_quote(&entitlements),
            );
            self.run(&command)
                .await
                .context(format!("prepare {name} for Freya"))?;
        }
        self.freya = true;
        Ok(())
    }

    fn credential_command(&self, program: &str) -> String {
        if self.freya {
            format!("IPADECRYPT_FREYA_PLATFORMIZE=1 {}", shell_quote(program))
        } else {
            shell_quote(program)
        }
    }

    /// Removes the work directories (ipadecrypt `cleanup`).
    async fn cleanup(&self) {
        // Best effort: it runs after the outcome is known, and leftovers under the work
        // directory do not affect a later run.
        self.run(&format!(
            "rm -r -- {} {}",
            shell_quote(&self.dir),
            shell_quote(&self.trigger_dir)
        ))
        .await
        .ok();
    }
}

#[cfg(test)]
mod tests;
