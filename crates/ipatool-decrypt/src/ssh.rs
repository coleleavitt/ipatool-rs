//! SSH to a jailbroken device: login (key files, ssh-agent, password), commands as root
//! (directly for a root login, through `sudo` otherwise), and SFTP transfers.
//!
//! A port of ipadecrypt's two SSH clients, `internal/credmint/ssh.go` (itself a port of
//! fairplay-decrypt's `native_ssh.py`) and `internal/device/client.go`, on `russh`.
//! Unlike ipadecrypt it tries every login method OpenSSH would (ipadecrypt #57), takes
//! host entries from `~/.ssh/config`, runs commands directly for a root login instead
//! of through `sudo`, and names a missing `sudo` or a login outside the sudoers file
//! (ipadecrypt #27).

mod config;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::client::{self, Handle, Msg};
use russh::keys::agent::client::AgentClient;
use russh::keys::{self, HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{ChannelMsg, ChannelReadHalf, ChannelWriteHalf, Disconnect, Sig};
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::FileAttributes;
use tokio::io::{AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::{OnceCell, oneshot, watch};

pub use self::config::{DeviceConfig, Endpoint};

/// The local port of the USB tunnel when none is configured (ipadecrypt `defaultUSBPort`).
pub const DEFAULT_USB_PORT: u16 = 2222;
/// How long one root command may run (ipadecrypt credmint `runTimeout`).
pub const RUN_TIMEOUT: Duration = Duration::from_secs(120);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// An SSH or device command failure.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The TCP connection, the SSH handshake or a channel request failed.
    #[error("{context}: {source}")]
    Ssh {
        /// What was attempted.
        context: String,
        /// The underlying error.
        #[source]
        source: russh::Error,
    },
    /// An SFTP request failed.
    #[error("{context}: {source}")]
    Sftp {
        /// What was attempted.
        context: String,
        /// The underlying error.
        #[source]
        source: russh_sftp::client::error::Error,
    },
    /// A local I/O failure.
    #[error("{context}: {source}")]
    Io {
        /// What was attempted.
        context: String,
        /// The underlying error.
        #[source]
        source: std::io::Error,
    },
    /// No login method was accepted.
    #[error("SSH login as {user} failed (tried: {tried})")]
    Auth {
        /// The login.
        user: String,
        /// The methods that were tried.
        tried: String,
    },
    /// A key file could not be read or decrypted.
    #[error("read key {path}: {source}")]
    Key {
        /// The key file.
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: keys::Error,
    },
    /// The login is not root and the device has no `sudo`.
    #[error("{user} is not root and the device has no sudo; install sudo or log in as root")]
    SudoMissing {
        /// The login.
        user: String,
    },
    /// The login is not allowed to use `sudo`.
    #[error("{user} is not in the device's sudoers file; add it (visudo) or log in as root")]
    NotInSudoers {
        /// The login.
        user: String,
    },
    /// `sudo` refused the password (ipadecrypt `ErrSudoPasswordRejected`).
    #[error("sudo password rejected")]
    SudoPasswordRejected,
    /// The login is not root and no password for `sudo` is available.
    #[error("{user} is not root and no sudo password is available")]
    NoSudoPassword {
        /// The login.
        user: String,
    },
    /// A command exited non-zero (ipadecrypt credmint `run`).
    #[error("device command failed (exit {code}): {output}")]
    Command {
        /// The exit status, or -1 when the command died from a signal.
        code: i64,
        /// stdout and stderr, trimmed.
        output: String,
    },
    /// A command did not finish in time.
    #[error("device command timed out: {0}")]
    Timeout(String),
    /// Anything else, with its message.
    #[error("{0}")]
    Other(String),
}

/// Result alias for this module.
pub type Result<T> = std::result::Result<T, Error>;

fn ssh_err(context: impl Into<String>) -> impl FnOnce(russh::Error) -> Error {
    let context = context.into();
    move |source| Error::Ssh { context, source }
}

fn sftp_err(context: impl Into<String>) -> impl FnOnce(russh_sftp::client::error::Error) -> Error {
    let context = context.into();
    move |source| Error::Sftp { context, source }
}

fn io_err(context: impl Into<String>) -> impl FnOnce(std::io::Error) -> Error {
    let context = context.into();
    move |source| Error::Io { context, source }
}

/// The secrets a login may need.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Secret {
    /// The SSH password of the login.
    Password,
    /// The passphrase of an encrypted key file.
    KeyPassphrase,
    /// The password `sudo` asks for when the login authenticated without one.
    SudoPassword,
}

/// Supplies secrets on demand, so a key or agent login never asks for a password.
pub trait Secrets: Send + Sync {
    /// The secret of `kind`, described by `label` (a login or a key path), or `None` when
    /// there is none.
    fn get(&self, kind: Secret, label: &str) -> Option<String>;
}

/// POSIX single quoting (ipadecrypt `shellQuote`).
#[must_use]
pub fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', r"'\''"))
}

/// What a finished command produced.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Output {
    /// Standard output (empty when it was streamed to a writer).
    pub stdout: Vec<u8>,
    /// Standard error.
    pub stderr: Vec<u8>,
    /// The exit status, or -1 when the command died from a signal or sent none.
    pub code: i64,
}

impl Output {
    fn combined(&self) -> String {
        let mut text = String::from_utf8_lossy(&self.stdout).into_owned();
        text.push_str(&String::from_utf8_lossy(&self.stderr));
        text.trim().to_owned()
    }
}

/// Accepts any host key, as ipadecrypt does (`ssh.InsecureIgnoreHostKey`): a jailbroken
/// device's key changes with every re-jailbreak and USB tunnels share `127.0.0.1`.
struct AnyHostKey;

impl client::Handler for AnyHostKey {
    type Error = russh::Error;

    fn check_server_key(
        &mut self,
        _server_public_key: &PublicKeyOrCertificate,
    ) -> impl Future<Output = std::result::Result<bool, Self::Error>> + Send {
        std::future::ready(Ok(true))
    }
}

/// An open SSH and SFTP session to the device.
pub struct Remote {
    handle: Handle<AnyHostKey>,
    sftp: SftpSession,
    user: String,
    /// The password the login used, which `sudo` reuses.
    login_password: Option<String>,
    sudo_password: OnceCell<String>,
    secrets: Arc<dyn Secrets>,
    _tunnel: Option<tokio::process::Child>,
}

impl Remote {
    /// Connects and logs in to `endpoint`. With `usb` the connection goes to a local
    /// `iproxy` tunnel to the device's port 22, started unless the port already answers
    /// (ipadecrypt `startTunnel`); `udid` selects the device.
    ///
    /// # Errors
    /// If the tunnel, the connection, the login or the SFTP subsystem fails.
    pub async fn connect(
        endpoint: &Endpoint,
        usb: Option<Option<&str>>,
        secrets: Arc<dyn Secrets>,
    ) -> Result<Self> {
        let tunnel = match usb {
            Some(udid) => start_tunnel(udid, endpoint.port).await?,
            None => None,
        };
        let address = format!("{}:{}", endpoint.host, endpoint.port);
        let stream = tokio::time::timeout(
            CONNECT_TIMEOUT,
            tokio::net::TcpStream::connect((endpoint.host.as_str(), endpoint.port)),
        )
        .await
        .map_err(|_| Error::Other(format!("dial {address}: timed out")))?
        .map_err(io_err(format!("dial {address}")))?;
        let config = Arc::new(client::Config {
            keepalive_interval: Some(Duration::from_secs(15)),
            ..client::Config::default()
        });
        let mut handle = tokio::time::timeout(
            CONNECT_TIMEOUT,
            client::connect_stream(config, stream, AnyHostKey),
        )
        .await
        .map_err(|_| Error::Other(format!("ssh handshake with {address}: timed out")))?
        .map_err(ssh_err("ssh handshake"))?;
        let login_password = authenticate(&mut handle, endpoint, secrets.as_ref()).await?;
        let channel = handle
            .channel_open_session()
            .await
            .map_err(ssh_err("sftp open"))?;
        channel
            .request_subsystem(true, "sftp")
            .await
            .map_err(ssh_err("sftp open"))?;
        let sftp = SftpSession::new(channel.into_stream())
            .await
            .map_err(sftp_err("sftp open"))?;
        Ok(Self {
            handle,
            sftp,
            user: endpoint.user.clone(),
            login_password,
            sudo_password: OnceCell::new(),
            secrets,
            _tunnel: tunnel,
        })
    }

    /// The SSH login.
    #[must_use]
    pub fn user(&self) -> &str {
        &self.user
    }

    /// Whether the login is root, so commands run without `sudo`.
    #[must_use]
    pub fn is_root(&self) -> bool {
        self.user == "root"
    }

    /// Ends the session.
    pub async fn close(self) {
        // Best effort: the session is over either way, and a peer that already hung up
        // makes both fail.
        self.sftp.close().await.ok();
        self.handle
            .disconnect(Disconnect::ByApplication, "", "en")
            .await
            .ok();
    }

    /// Runs `command` as the login, without elevation (ipadecrypt `Client.Run`).
    ///
    /// # Errors
    /// On a transport failure or after `timeout`.
    pub async fn exec(&self, command: &str, timeout: Option<Duration>) -> Result<Output> {
        let mut stdout = Vec::new();
        let mut output = self
            .exec_inner(command, Vec::new(), &mut stdout, &mut |_| {}, timeout)
            .await?;
        output.stdout = stdout;
        Ok(output)
    }

    /// The command line and stdin that run `command` as root: as is for a root login,
    /// else `sudo -S -p '' sh -c '<command>'` with the password as the first stdin line
    /// (ipadecrypt credmint `asRoot`).
    async fn as_root(&self, command: &str, stdin: &[u8]) -> Result<(String, Vec<u8>)> {
        if self.is_root() {
            return Ok((command.to_owned(), stdin.to_vec()));
        }
        let password = self
            .sudo_password
            .get_or_try_init(|| async {
                self.login_password
                    .clone()
                    .or_else(|| self.secrets.get(Secret::SudoPassword, &self.user))
                    .ok_or_else(|| Error::NoSudoPassword {
                        user: self.user.clone(),
                    })
            })
            .await?;
        let mut input = Vec::with_capacity(password.len() + 1 + stdin.len());
        input.extend_from_slice(password.as_bytes());
        input.push(b'\n');
        input.extend_from_slice(stdin);
        Ok((
            format!("sudo -S -p '' sh -c {}", shell_quote(command)),
            input,
        ))
    }

    fn check_sudo(&self, output: &Output) -> Result<()> {
        check_sudo(&self.user, output)
    }

    /// Runs `command` as root and reports its exit status without treating a non-zero one
    /// as an error (ipadecrypt credmint `runCode`, device `RunSudo`).
    ///
    /// # Errors
    /// On a transport failure, a `sudo` failure or after `timeout`.
    pub async fn run_code(&self, command: &str, timeout: Option<Duration>) -> Result<Output> {
        let (line, stdin) = self.as_root(command, &[]).await?;
        let mut stdout = Vec::new();
        let mut output = self
            .exec_inner(&line, stdin, &mut stdout, &mut |_| {}, timeout)
            .await
            .map_err(|error| relabel_timeout(error, command))?;
        output.stdout = stdout;
        self.check_sudo(&output)?;
        Ok(output)
    }

    /// Runs `command` as root with `stdin` and returns its stdout, failing with the
    /// combined output on a non-zero exit (ipadecrypt credmint `run`).
    ///
    /// # Errors
    /// On a transport failure, a `sudo` failure, a non-zero exit or after
    /// [`RUN_TIMEOUT`].
    pub async fn run_with_stdin(&self, command: &str, stdin: &[u8]) -> Result<Vec<u8>> {
        let (line, stdin) = self.as_root(command, stdin).await?;
        let mut stdout = Vec::new();
        let mut output = self
            .exec_inner(&line, stdin, &mut stdout, &mut |_| {}, Some(RUN_TIMEOUT))
            .await
            .map_err(|error| relabel_timeout(error, command))?;
        output.stdout = stdout;
        self.check_sudo(&output)?;
        if output.code != 0 {
            return Err(Error::Command {
                code: output.code,
                output: output.combined(),
            });
        }
        Ok(output.stdout)
    }

    /// [`Remote::run_with_stdin`] with no stdin.
    ///
    /// # Errors
    /// As [`Remote::run_with_stdin`].
    pub async fn run(&self, command: &str) -> Result<Vec<u8>> {
        self.run_with_stdin(command, &[]).await
    }

    /// Runs `command` as root, streaming its stdout into `stdout` and each stderr line to
    /// `on_stderr` (ipadecrypt `RunSudoStream`). The returned output holds stderr only.
    ///
    /// # Errors
    /// On a transport failure, a `sudo` failure or when writing `stdout` fails.
    pub async fn run_stream(
        &self,
        command: &str,
        stdout: &mut (dyn AsyncWrite + Unpin + Send),
        on_stderr: &mut (dyn FnMut(&str) + Send),
    ) -> Result<Output> {
        let (line, stdin) = self.as_root(command, &[]).await?;
        let output = self
            .exec_inner(&line, stdin, stdout, on_stderr, None)
            .await?;
        self.check_sudo(&output)?;
        Ok(output)
    }

    async fn exec_inner(
        &self,
        line: &str,
        stdin: Vec<u8>,
        stdout: &mut (dyn AsyncWrite + Unpin + Send),
        on_stderr: &mut (dyn FnMut(&str) + Send),
        timeout: Option<Duration>,
    ) -> Result<Output> {
        let mut channel = self
            .handle
            .channel_open_session()
            .await
            .map_err(ssh_err("new session"))?;
        channel
            .exec(true, line)
            .await
            .map_err(ssh_err("start command"))?;
        if !stdin.is_empty() {
            channel
                .data_bytes(stdin)
                .await
                .map_err(ssh_err("write stdin"))?;
        }
        channel.eof().await.map_err(ssh_err("close stdin"))?;
        let deadline = timeout.map(|timeout| tokio::time::Instant::now() + timeout);
        let mut output = Output {
            code: -1,
            ..Output::default()
        };
        let mut lines = LineBuffer::default();
        loop {
            let message = match deadline {
                Some(deadline) => {
                    if let Ok(message) = tokio::time::timeout_at(deadline, channel.wait()).await {
                        message
                    } else {
                        // Best effort: the timeout is the error to report, and the channel
                        // may already be gone.
                        channel.signal(Sig::KILL).await.ok();
                        channel.close().await.ok();
                        return Err(Error::Timeout(line.to_owned()));
                    }
                }
                None => channel.wait().await,
            };
            match message {
                Some(ChannelMsg::Data { data }) => stdout
                    .write_all(&data)
                    .await
                    .map_err(io_err("write command output"))?,
                Some(ChannelMsg::ExtendedData { data, ext: 1 }) => {
                    output.stderr.extend_from_slice(&data);
                    lines.push(&data, on_stderr);
                }
                Some(ChannelMsg::ExitStatus { exit_status }) => {
                    output.code = i64::from(exit_status);
                }
                Some(ChannelMsg::Failure) => {
                    return Err(Error::Other(format!("the device refused to run {line}")));
                }
                Some(ChannelMsg::Close) | None => break,
                Some(_) => {}
            }
        }
        lines.finish(on_stderr);
        stdout
            .flush()
            .await
            .map_err(io_err("write command output"))?;
        Ok(output)
    }

    /// Starts `command` as root in the background, watching its stderr for
    /// `ready_marker` (ipadecrypt credmint `start`).
    ///
    /// # Errors
    /// If the command cannot be started.
    pub async fn start(&self, command: &str, ready_marker: &str) -> Result<RemoteCommand> {
        let (line, stdin) = self.as_root(command, &[]).await?;
        let channel = self
            .handle
            .channel_open_session()
            .await
            .map_err(ssh_err("new session"))?;
        channel
            .exec(true, line.as_str())
            .await
            .map_err(ssh_err(format!("start {command}")))?;
        if !stdin.is_empty() {
            channel
                .data_bytes(stdin)
                .await
                .map_err(ssh_err("write stdin"))?;
        }
        channel.eof().await.map_err(ssh_err("close stdin"))?;
        let (read, write) = channel.split();
        let stderr = Arc::new(Mutex::new(Vec::new()));
        let (ready_tx, ready) = oneshot::channel();
        let (done_tx, done) = watch::channel(None);
        tokio::spawn(watch_command(
            read,
            ready_marker.to_owned(),
            Arc::clone(&stderr),
            ready_tx,
            done_tx,
        ));
        Ok(RemoteCommand {
            write,
            ready: Some(ready),
            done,
            stderr,
        })
    }

    /// Reads a file over SFTP; for a non-root login through `cat` as root, since SFTP
    /// runs as the login (ipadecrypt credmint `readFile`).
    ///
    /// # Errors
    /// If the file cannot be read.
    pub async fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        if !self.is_root() {
            return self.run(&format!("cat {}", shell_quote(path))).await;
        }
        let mut file = self
            .sftp
            .open(path)
            .await
            .map_err(sftp_err(format!("open {path}")))?;
        let mut data = Vec::new();
        file.read_to_end(&mut data)
            .await
            .map_err(io_err(format!("read {path}")))?;
        Ok(data)
    }

    /// Creates `path` over SFTP with `data` and `mode` (ipadecrypt credmint `writeFile`).
    ///
    /// # Errors
    /// If the file cannot be created, written or chmodded.
    pub async fn write_file(&self, path: &str, data: &[u8], mode: u32) -> Result<()> {
        let mut file = self
            .sftp
            .create(path)
            .await
            .map_err(sftp_err(format!("create {path}")))?;
        file.write_all(data)
            .await
            .map_err(io_err(format!("write {path}")))?;
        file.shutdown()
            .await
            .map_err(io_err(format!("close {path}")))?;
        self.chmod(path, mode).await
    }

    /// Uploads the local file `source` to `path`, creating its parent directories, then
    /// chmods it to `mode` (ipadecrypt `Client.Upload`). A failed upload removes `path`.
    ///
    /// # Errors
    /// If reading, creating, writing or chmodding fails.
    pub async fn upload(&self, source: &Path, path: &str, mode: u32) -> Result<()> {
        if let Some((parent, _)) = path.rsplit_once('/')
            && !parent.is_empty()
        {
            self.mkdir_all(parent).await?;
        }
        let result = async {
            let mut local = tokio::fs::File::open(source)
                .await
                .map_err(io_err(format!("open {}", source.display())))?;
            let mut file = self
                .sftp
                .create(path)
                .await
                .map_err(sftp_err(format!("create {path}")))?;
            tokio::io::copy(&mut local, &mut file)
                .await
                .map_err(io_err(format!("upload {path}")))?;
            file.shutdown()
                .await
                .map_err(io_err(format!("close {path}")))?;
            self.chmod(path, mode).await
        }
        .await;
        if result.is_err() {
            // Best effort: the upload error is the one to report.
            self.sftp.remove_file(path).await.ok();
        }
        result
    }

    /// Streams the remote file `path` into `out` (ipadecrypt `Client.Download`).
    ///
    /// # Errors
    /// If the file cannot be opened or copied.
    pub async fn download(
        &self,
        path: &str,
        out: &mut (dyn AsyncWrite + Unpin + Send),
    ) -> Result<u64> {
        let mut file = self
            .sftp
            .open(path)
            .await
            .map_err(sftp_err(format!("open remote {path}")))?;
        let copied = tokio::io::copy(&mut file, out)
            .await
            .map_err(io_err(format!("download {path}")))?;
        out.flush()
            .await
            .map_err(io_err(format!("download {path}")))?;
        Ok(copied)
    }

    async fn chmod(&self, path: &str, mode: u32) -> Result<()> {
        let attributes = FileAttributes {
            permissions: Some(mode),
            ..FileAttributes::empty()
        };
        self.sftp
            .set_metadata(path, attributes)
            .await
            .map_err(sftp_err(format!("chmod {path}")))
    }

    /// Creates `path` and its missing parents over SFTP (`sftp.MkdirAll`).
    ///
    /// # Errors
    /// If a directory cannot be created.
    pub async fn mkdir_all(&self, path: &str) -> Result<()> {
        let mut current = String::new();
        for part in path.split('/') {
            if part.is_empty() {
                if current.is_empty() {
                    current.push('/');
                }
                continue;
            }
            if !current.is_empty() && !current.ends_with('/') {
                current.push('/');
            }
            current.push_str(part);
            match self.sftp.metadata(current.as_str()).await {
                Ok(metadata) if metadata.is_dir() => {}
                Ok(_) => {
                    return Err(Error::Other(format!(
                        "mkdir {path}: {current} is not a directory"
                    )));
                }
                Err(_) => self
                    .sftp
                    .create_dir(current.as_str())
                    .await
                    .map_err(sftp_err(format!("mkdir {path}")))?,
            }
        }
        Ok(())
    }

    /// The size of the remote file `path`, or `None` when it does not exist.
    ///
    /// # Errors
    /// Never for a missing file; on other SFTP failures.
    pub async fn size(&self, path: &str) -> Result<Option<u64>> {
        match self.sftp.metadata(path).await {
            Ok(metadata) => Ok(Some(metadata.len())),
            Err(russh_sftp::client::error::Error::Status(status))
                if status.status_code == russh_sftp::protocol::StatusCode::NoSuchFile =>
            {
                Ok(None)
            }
            Err(error) => Err(sftp_err(format!("stat {path}"))(error)),
        }
    }

    /// Removes the remote file `path` over SFTP.
    ///
    /// # Errors
    /// If it cannot be removed.
    pub async fn remove(&self, path: &str) -> Result<()> {
        self.sftp
            .remove_file(path)
            .await
            .map_err(sftp_err(format!("remove {path}")))
    }
}

/// Maps the `sudo` failures of a non-root login's command to their errors.
fn check_sudo(user: &str, output: &Output) -> Result<()> {
    if user == "root" || output.code == 0 {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.contains("sudo: command not found")
        || stderr.contains("sudo: not found")
        || stderr.contains("sudo: No such file or directory")
    {
        return Err(Error::SudoMissing {
            user: user.to_owned(),
        });
    }
    if stderr.contains("is not in the sudoers file") {
        return Err(Error::NotInSudoers {
            user: user.to_owned(),
        });
    }
    // ipadecrypt `RunSudoStream`'s rejection check.
    if stderr.contains("incorrect password")
        || stderr.contains("try again")
        || stderr.contains("password is required")
    {
        return Err(Error::SudoPasswordRejected);
    }
    Ok(())
}

fn relabel_timeout(error: Error, command: &str) -> Error {
    match error {
        Error::Timeout(_) => Error::Timeout(command.to_owned()),
        other => other,
    }
}

/// Splits stderr chunks into lines for a callback.
#[derive(Default)]
struct LineBuffer {
    partial: Vec<u8>,
}

impl LineBuffer {
    fn push(&mut self, data: &[u8], on_line: &mut (dyn FnMut(&str) + Send)) {
        self.partial.extend_from_slice(data);
        while let Some(end) = self.partial.iter().position(|&byte| byte == b'\n') {
            let line: Vec<u8> = self.partial.drain(..=end).collect();
            on_line(String::from_utf8_lossy(&line[..end]).trim_end_matches('\r'));
        }
    }

    fn finish(&mut self, on_line: &mut (dyn FnMut(&str) + Send)) {
        if !self.partial.is_empty() {
            on_line(&String::from_utf8_lossy(&self.partial));
            self.partial.clear();
        }
    }
}

/// How a background command ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Exit {
    /// The exit status, or -1 for a signal or no status.
    pub code: i64,
}

async fn watch_command(
    mut read: ChannelReadHalf,
    ready_marker: String,
    stderr: Arc<Mutex<Vec<u8>>>,
    ready: oneshot::Sender<()>,
    done: watch::Sender<Option<Exit>>,
) {
    let mut ready = Some(ready);
    let mut code = -1;
    let mut lines = LineBuffer::default();
    let mut on_line = |line: &str| {
        if let Ok(mut buffer) = stderr.lock() {
            buffer.extend_from_slice(line.as_bytes());
            buffer.push(b'\n');
        }
        if !ready_marker.is_empty()
            && line.contains(ready_marker.as_str())
            && let Some(sender) = ready.take()
        {
            // The receiver is gone when nobody waits for readiness any more.
            sender.send(()).ok();
        }
    };
    while let Some(message) = read.wait().await {
        match message {
            ChannelMsg::ExtendedData { data, ext: 1 } => lines.push(&data, &mut on_line),
            ChannelMsg::ExitStatus { exit_status } => code = i64::from(exit_status),
            ChannelMsg::Close => break,
            // Stdout, EOF and the other channel messages carry nothing this watcher needs.
            _ => {}
        }
    }
    lines.finish(&mut on_line);
    // Every receiver is gone when the command was dropped; nobody needs the exit then.
    done.send(Some(Exit { code })).ok();
}

/// A device program running in the background whose stderr is watched for a readiness
/// marker (ipadecrypt credmint `remoteCmd`).
pub struct RemoteCommand {
    write: ChannelWriteHalf<Msg>,
    ready: Option<oneshot::Receiver<()>>,
    done: watch::Receiver<Option<Exit>>,
    stderr: Arc<Mutex<Vec<u8>>>,
}

impl RemoteCommand {
    /// Its stderr so far, trimmed.
    #[must_use]
    pub fn stderr(&self) -> String {
        self.stderr
            .lock()
            .map_or_default(|buffer| String::from_utf8_lossy(&buffer).trim().to_owned())
    }

    /// Whether it is still running.
    #[must_use]
    pub fn running(&self) -> bool {
        self.done.borrow().is_none()
    }

    async fn exited(&mut self) -> Exit {
        loop {
            if let Some(exit) = *self.done.borrow() {
                return exit;
            }
            if self.done.changed().await.is_err() {
                return self.done.borrow().unwrap_or(Exit { code: -1 });
            }
        }
    }

    /// Waits until the readiness marker appears (ipadecrypt `waitReady`).
    ///
    /// # Errors
    /// If the program exits first or `timeout` passes.
    pub async fn wait_ready(&mut self, timeout: Duration) -> Result<()> {
        let Some(ready) = self.ready.take() else {
            return Ok(());
        };
        let mut done = self.done.clone();
        let became_ready = tokio::select! {
            result = ready => result.is_ok(),
            _ = done.wait_for(Option::is_some) => false,
            () = tokio::time::sleep(timeout) => {
                return Err(Error::Other("program did not become ready".to_owned()));
            }
        };
        if became_ready {
            return Ok(());
        }
        let code = self.done.borrow().map_or(-1, |exit| exit.code);
        Err(Error::Other(format!(
            "program exited before ready: exit {code}: {}",
            self.stderr()
        )))
    }

    /// Waits for it to exit, stopping it after `timeout` (ipadecrypt `wait`).
    ///
    /// # Errors
    /// On a non-zero exit or a timeout.
    pub async fn wait(&mut self, timeout: Duration) -> Result<()> {
        if let Ok(exit) = tokio::time::timeout(timeout, self.exited()).await {
            if exit.code == 0 {
                return Ok(());
            }
            return Err(Error::Other(format!(
                "exit {}: {}",
                exit.code,
                self.stderr()
            )));
        }
        self.stop().await;
        Err(Error::Other("program timed out".to_owned()))
    }

    /// Sends SIGTERM and closes the channel (ipadecrypt `stop`).
    pub async fn stop(&self) {
        // Best effort: a program that already exited has closed the channel.
        self.write.signal(Sig::TERM).await.ok();
        self.write.close().await.ok();
    }
}

/// Tries the login methods in OpenSSH's order: the identity files, the agent's keys,
/// then the password. Returns the password when that is what logged in.
async fn authenticate(
    handle: &mut Handle<AnyHostKey>,
    endpoint: &Endpoint,
    secrets: &dyn Secrets,
) -> Result<Option<String>> {
    let user = endpoint.user.as_str();
    let rsa_hash = handle
        .best_supported_rsa_hash()
        .await
        .map_err(ssh_err("ssh handshake"))?
        .flatten();
    let mut tried = Vec::new();
    for path in &endpoint.identity_files {
        if !path.is_file() {
            if endpoint.explicit_identity {
                return Err(Error::Io {
                    context: format!("read key {}", path.display()),
                    source: std::io::ErrorKind::NotFound.into(),
                });
            }
            continue;
        }
        if handle.is_closed() {
            break;
        }
        let key = load_key(path, secrets)?;
        tried.push(format!("key {}", path.display()));
        let result = handle
            .authenticate_publickey(user, PrivateKeyWithHashAlg::new(Arc::new(key), rsa_hash))
            .await
            .map_err(ssh_err("ssh login"))?;
        if result.success() {
            return Ok(None);
        }
    }
    if try_agent(handle, endpoint, rsa_hash, &mut tried).await? {
        return Ok(None);
    }
    if handle.is_closed() {
        tried.push("then the server closed the connection".to_owned());
    } else if let Some(password) =
        secrets.get(Secret::Password, &format!("{user}@{}", endpoint.host))
    {
        tried.push("password".to_owned());
        let result = handle
            .authenticate_password(user, password.clone())
            .await
            .map_err(ssh_err("ssh login"))?;
        if result.success() {
            return Ok(Some(password));
        }
    }
    Err(Error::Auth {
        user: user.to_owned(),
        tried: if tried.is_empty() {
            "nothing: no key, agent or password".to_owned()
        } else {
            tried.join(", ")
        },
    })
}

fn load_key(path: &Path, secrets: &dyn Secrets) -> Result<keys::PrivateKey> {
    match keys::load_secret_key(path, None) {
        Err(keys::Error::KeyIsEncrypted) => {
            let passphrase = secrets
                .get(Secret::KeyPassphrase, &path.display().to_string())
                .unwrap_or_default();
            keys::load_secret_key(path, Some(&passphrase)).map_err(|source| Error::Key {
                path: path.to_path_buf(),
                source,
            })
        }
        result => result.map_err(|source| Error::Key {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// Tries each key the endpoint's ssh-agent holds.
async fn try_agent(
    handle: &mut Handle<AnyHostKey>,
    endpoint: &Endpoint,
    rsa_hash: Option<HashAlg>,
    tried: &mut Vec<String>,
) -> Result<bool> {
    let Some(socket) = &endpoint.agent else {
        return Ok(false);
    };
    #[cfg(unix)]
    let agent = AgentClient::connect_uds(socket)
        .await
        .ok()
        .map(AgentClient::dynamic);
    #[cfg(windows)]
    let agent = AgentClient::connect_named_pipe(socket)
        .await
        .ok()
        .map(AgentClient::dynamic);
    let Some(mut agent) = agent else {
        return Ok(false);
    };
    let Ok(identities) = agent.request_identities().await else {
        return Ok(false);
    };
    for identity in identities {
        let key = identity.public_key().into_owned();
        tried.push(format!("agent key {}", key.algorithm()));
        let hash = if key.algorithm().is_rsa() {
            rsa_hash
        } else {
            None
        };
        match handle
            .authenticate_publickey_with(&endpoint.user, key, hash, &mut agent)
            .await
        {
            Ok(result) if result.success() => return Ok(true),
            // The server hung up, typically after too many failed keys (MaxAuthTries).
            _ if handle.is_closed() => return Ok(false),
            _ => {}
        }
    }
    Ok(false)
}

/// Starts `iproxy <port>:22 [-u <udid>]` unless the port already answers, and waits up
/// to three seconds for it to open (ipadecrypt `startTunnel`).
async fn start_tunnel(udid: Option<&str>, port: u16) -> Result<Option<tokio::process::Child>> {
    let probe = || async {
        tokio::time::timeout(
            Duration::from_secs(1),
            tokio::net::TcpStream::connect(("127.0.0.1", port)),
        )
        .await
        .is_ok_and(|result| result.is_ok())
    };
    if probe().await {
        return Ok(None);
    }
    let mut command = tokio::process::Command::new("iproxy");
    command.arg(format!("{port}:22"));
    if let Some(udid) = udid.filter(|udid| !udid.is_empty()) {
        command.args(["-u", udid]);
    }
    let mut child = command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                Error::Other("USB mode needs iproxy on PATH (libimobiledevice); install it or use a network connection".to_owned())
            } else {
                Error::Io {
                    context: "start iproxy".to_owned(),
                    source: error,
                }
            }
        })?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(_)) = child.try_wait() {
            return Err(Error::Other(
                "USB SSH tunnel exited before opening".to_owned(),
            ));
        }
        if probe().await {
            return Ok(Some(child));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err(Error::Other("USB SSH tunnel did not open".to_owned()))
}

#[cfg(test)]
mod tests;
