//! End-to-end checks of the device side against a fake jailbroken iPhone: a real OpenSSH
//! server in a user namespace with the iOS paths and fake device tools
//! (`tests/fake-device/start.sh`). The uploaded Mach-O programs are run by the fake's
//! binfmt handler, which logs what it ran and answers like the real programs.
//! Nothing runs on a device.
//!
//! Opt-in (Linux, with user namespaces, `binfmt_misc` in them, sshd, python3, openssl):
//! `IPATOOL_TEST_FAKE_DEVICE=1 cargo test -p ipatool-decrypt --test fake_device`.

#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use aes::Aes128;
use aes::cipher::block_padding::NoPadding;
use aes::cipher::{BlockModeEncrypt, KeyIvInit};
use ipatool_decrypt::credmint::{self, Kind};
use ipatool_decrypt::ondevice::{self, Log, Options};
use ipatool_decrypt::ssh::{self, DeviceConfig, Remote, Secret, Secrets};
use md5::{Digest as _, Md5};
use sha2::Sha256;

const CREDENTIAL: [u8; 16] = *b"fake-credential!";
const ARCADE_CREDENTIAL: [u8; 16] = *b"arcade-cred-0123";
const DSID: u64 = 0x1_0000_3039;
const UDID: &str = "00008030-001A2B3C4D5E6F70";
const ROOT_PASSWORD: &str = "alpine-root";
const MOBILE_PASSWORD: &str = "alpine-mobile";

fn enabled() -> bool {
    std::env::var_os("IPATOOL_TEST_FAKE_DEVICE").is_some()
}

fn atom(kind: [u8; 4], body: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(body.len() + 8)
        .unwrap()
        .to_be_bytes()
        .to_vec();
    out.extend_from_slice(&kind);
    out.extend_from_slice(body);
    out
}

/// A SINF whose `priv` record `credential` decodes.
fn sinf(credential: [u8; 16], user: u32, key0: u8) -> Vec<u8> {
    let (name, iviv) = (b"Fake Owner\0\0", [7u8; 16]);
    let mut clear = vec![0u8; 448];
    clear[..4].copy_from_slice(b"itun");
    clear[20..24].copy_from_slice(b"key ");
    clear[44..48].copy_from_slice(b"iviv");
    let mut hasher = Md5::new();
    hasher.update(&name[..10]);
    hasher.update(iviv);
    let iv: [u8; 16] = hasher.finalize().into();
    let key = credential.map(|byte| byte ^ b'0');
    let private = cbc::Encryptor::<Aes128>::new(&key.into(), &iv.into())
        .encrypt_padded_vec::<NoPadding>(&clear);
    let schi = [
        atom(*b"user", &user.to_be_bytes()),
        atom(*b"key ", &[key0, 0, 0, 1]),
        atom(*b"iviv", &iviv),
        atom(*b"name", name),
        atom(*b"priv", &private),
    ]
    .concat();
    atom(*b"sinf", &atom(*b"schi", &schi))
}

/// A thin arm64 Mach-O with an encrypted region of 64 bytes at 64.
fn macho(cryptid: u32, fill: u8) -> Vec<u8> {
    let mut data = Vec::new();
    for word in [
        0xfeed_facf,
        0x0100_000c,
        0,
        2,
        1,
        24,
        0,
        0,
        0x2c,
        24,
        64,
        64,
        cryptid,
        0,
    ] {
        data.extend_from_slice(&u32::to_le_bytes(word));
    }
    data.resize(64, 0);
    data.resize(128, fill);
    data.resize(256, 0x5a);
    data
}

fn info_plist(bundle_id: &str, executable: &str, min_os: &str) -> Vec<u8> {
    let mut info = plist::Dictionary::new();
    info.insert("CFBundleIdentifier".into(), bundle_id.into());
    info.insert("CFBundleExecutable".into(), executable.into());
    info.insert("CFBundleShortVersionString".into(), "1.0".into());
    info.insert("MinimumOSVersion".into(), min_os.into());
    info.insert("UIDeviceFamily".into(), plist::Value::Array(vec![1.into()]));
    let mut out = Vec::new();
    plist::to_writer_xml(&mut out, &plist::Value::Dictionary(info)).unwrap();
    out
}

/// A zip with the entries stored.
fn zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let (mut out, mut central) = (Vec::new(), Vec::new());
    for (name, data) in entries {
        let offset = u32::try_from(out.len()).unwrap();
        let (crc, size) = (crc32fast::hash(data), u32::try_from(data.len()).unwrap());
        let mut common = Vec::new();
        for (value, width) in [(20, 2), (0, 2), (0, 2), (0, 4)] {
            common.extend_from_slice(&u32::to_le_bytes(value)[..width]);
        }
        common.extend_from_slice(&crc.to_le_bytes());
        common.extend_from_slice(&size.to_le_bytes());
        common.extend_from_slice(&size.to_le_bytes());
        common.extend_from_slice(&u16::try_from(name.len()).unwrap().to_le_bytes());
        common.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&common);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&common);
        central.extend_from_slice(&[0; 10]);
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let (central_offset, count) = (
        u32::try_from(out.len()).unwrap(),
        u16::try_from(entries.len()).unwrap(),
    );
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&u32::try_from(central.len()).unwrap().to_le_bytes());
    out.extend_from_slice(&central_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// The multiplicative inverse of `2i+1` is what `arcade-capture` scrambles with; this
/// writes the credential into a block the way the Arcade search undoes it.
fn arcade_block(credential: [u8; 16], mask: [u8; 16], offset: usize, base: u8) -> Vec<u8> {
    let mut block: Vec<u8> = (0..64u8).collect();
    for (i, &byte) in credential.iter().enumerate() {
        let index = u8::try_from(i).unwrap();
        let value = (byte ^ 0x30)
            .wrapping_mul(2 * index + 1)
            .wrapping_add(index);
        block[offset + i] = value ^ mask[(offset + i) & 15] ^ base;
    }
    block
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, byte| {
        write!(out, "{byte:02x}").expect("writing to a String");
        out
    })
}

struct FakeDevice {
    dir: tempfile::TempDir,
    port: u16,
    _sshd: tokio::process::Child,
}

impl FakeDevice {
    fn root(&self) -> PathBuf {
        self.dir.path().join("root")
    }

    fn state(&self, name: &str) -> PathBuf {
        self.root().join("fake/state").join(name)
    }

    fn set_config(&self, extra: &[(&str, serde_json::Value)]) {
        let first: [u8; 16] = [
            3, 9, 27, 81, 243, 17, 51, 153, 203, 97, 35, 105, 59, 177, 19, 57,
        ];
        let mask = first.map(|byte| byte ^ first[0]);
        let mut config = serde_json::json!({
            "device_id": "6097a4b0c20a0a9f00008030001a2b3c4d5e6f70",
            "credential": hex(&CREDENTIAL),
            "license": hex(&sinf(CREDENTIAL, u32::try_from(DSID & 0xffff_ffff).unwrap(), 1)),
            "arcade_blocks": [hex(&[0; 32]), hex(&arcade_block(ARCADE_CREDENTIAL, mask, 7, 0x5d)), hex(&[0; 32])],
        });
        for (key, value) in extra {
            config[*key] = value.clone();
        }
        std::fs::write(self.state("config.json"), config.to_string()).unwrap();
    }

    fn install(&self, container: &str, app: &str, bundle_id: &str, license: &[u8]) {
        let bundle = self
            .root()
            .join("var/containers/Bundle/Application")
            .join(container)
            .join(format!("{app}.app"));
        std::fs::create_dir_all(bundle.join("SC_Info")).unwrap();
        std::fs::write(
            bundle.join("Info.plist"),
            info_plist(bundle_id, app, "15.0"),
        )
        .unwrap();
        std::fs::write(bundle.join("SC_Info").join(format!("{app}.sinf")), license).unwrap();
        std::fs::write(bundle.join(app), macho(1, 0xaa)).unwrap();
        set_mode(&bundle.join(app), 0o755);
    }

    async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("root/fake/state");
        std::fs::create_dir_all(&state).unwrap();
        std::fs::write(state.join("root.password"), ROOT_PASSWORD).unwrap();
        std::fs::write(state.join("mobile.password"), MOBILE_PASSWORD).unwrap();
        // The fairplayd image holds one 256x16 table (rows XOR a per-row constant).
        let first: [u8; 16] = [
            3, 9, 27, 81, 243, 17, 51, 153, 203, 97, 35, 105, 59, 177, 19, 57,
        ];
        let table: Vec<u8> = (0..=255u8)
            .flat_map(|row| first.map(|byte| byte ^ row.wrapping_mul(37)))
            .collect();
        std::fs::write(state.join("fairplayd-tables.bin"), table).unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fake-device/start.sh");
        let sshd = tokio::process::Command::new(script)
            .arg(dir.path())
            .arg(port.to_string())
            .stdout(std::process::Stdio::null())
            .stderr(std::fs::File::create(dir.path().join("sshd.log")).unwrap())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        for _ in 0..100 {
            if tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_ok()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let device = Self {
            dir,
            port,
            _sshd: sshd,
        };
        device.set_config(&[]);
        let user = u32::try_from(DSID & 0xffff_ffff).unwrap();
        // Sorted first: an app of another account, which the DSID filter skips.
        device.install(
            "0-OTHER",
            "Other",
            "com.example.other",
            &sinf(*b"another-account!", 1, 1),
        );
        device.install(
            "1-TRIGGER",
            "Trig",
            "com.example.trig",
            &sinf(CREDENTIAL, user, 1),
        );
        device.install(
            "2-ARCADE",
            "Game",
            "com.example.game",
            &sinf(ARCADE_CREDENTIAL, user, 4),
        );
        device
    }

    fn config(&self, user: &str) -> DeviceConfig {
        DeviceConfig {
            host: "127.0.0.1".into(),
            port: Some(self.port),
            user: Some(user.into()),
            ..DeviceConfig::default()
        }
    }

    fn calls(&self) -> Vec<serde_json::Value> {
        std::fs::read_to_string(self.state("calls.log"))
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// Fixed secrets; a key login gets no password.
struct Fixed {
    password: Option<&'static str>,
    sudo: Option<&'static str>,
}

impl Secrets for Fixed {
    fn get(&self, kind: Secret, _label: &str) -> Option<String> {
        match kind {
            Secret::Password => self.password,
            Secret::SudoPassword => self.sudo,
            Secret::KeyPassphrase => Some("key passphrase"),
        }
        .map(str::to_owned)
    }
}

async fn connect(
    endpoint: &ssh::Endpoint,
    password: Option<&'static str>,
    sudo: Option<&'static str>,
) -> ssh::Result<Remote> {
    Remote::connect(endpoint, None, Arc::new(Fixed { password, sudo })).await
}

struct Quiet;

impl Log for Quiet {
    fn step(&self, message: &str) {
        eprintln!("step: {message}");
    }

    fn detail(&self, message: &str) {
        eprintln!("detail: {message}");
    }
}

fn program_sha256(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("device")
        .join(name);
    hex(&<Sha256 as sha2::Digest>::digest(
        std::fs::read(path).unwrap(),
    ))
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one scenario each, sharing one fake device"
)]
async fn mints_and_decrypts_on_a_fake_device() {
    if !enabled() {
        eprintln!("skipped: set IPATOOL_TEST_FAKE_DEVICE=1");
        return;
    }
    let device = FakeDevice::start().await;
    let home = device.dir.path().join("home");

    // Password login as root; wrong passwords and keys are refused.
    // No ssh-agent: the test must not offer the keys of the agent it runs under.
    let ssh_config = "Host *\n    IdentityAgent none\n";
    let root = device
        .config("root")
        .endpoint(Some(ssh_config), Some(&home))
        .unwrap();
    assert_eq!(root.agent, None);
    let error = connect(&root, Some("wrong"), None).await.err().unwrap();
    assert!(matches!(error, ssh::Error::Auth { .. }), "{error}");
    let remote = connect(&root, Some(ROOT_PASSWORD), None).await.unwrap();
    assert!(remote.is_root());
    let minted = credmint::mint(&remote, Kind::Standard, Some(DSID), Some(UDID))
        .await
        .unwrap();
    assert_eq!(minted, CREDENTIAL);
    // The exact embedded programs were uploaded and run.
    let calls = device.calls();
    let ran = |name: &str| {
        calls
            .iter()
            .filter(|call| call["program"].as_str().unwrap().ends_with(name))
            .collect::<Vec<_>>()
    };
    for name in ["credential.ios", "trigger.ios"] {
        let runs = ran(name);
        assert!(!runs.is_empty(), "{name} ran");
        assert!(
            runs.iter()
                .all(|call| call["sha256"] == program_sha256(name)),
            "{name}"
        );
    }
    assert_eq!(ran("credential.ios")[0]["args"][0], "device-udid");
    // The work directories are gone.
    let leftovers: Vec<_> = std::fs::read_dir(device.root().join("var/tmp"))
        .unwrap()
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
    // A UDID of another device is refused.
    let error = credmint::mint(
        &remote,
        Kind::Standard,
        Some(DSID),
        Some("0123456789abcdef0123456789abcdef01234567"),
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("different device"), "{error}");

    // The on-device fallback as root: patch, install, helper, assemble, verify, uninstall.
    let work = tempfile::tempdir().unwrap();
    let source = work.path().join("dec.ipa");
    let info = info_plist("com.example.dec", "Dec", "17.0");
    let (main, framework) = (macho(1, 0xaa), macho(1, 0xbb));
    std::fs::write(
        &source,
        zip(&[
            ("Payload/Dec.app/Info.plist", &info),
            ("Payload/Dec.app/Dec", &main),
            ("Payload/Dec.app/Frameworks/F.framework/F", &framework),
            ("Payload/Dec.app/SC_Info/Dec.sinf", b"license"),
        ]),
    )
    .unwrap();
    let output = work.path().join("dec.decrypted.ipa");
    let summary = ondevice::decrypt(
        &remote,
        &source,
        "com.example.dec",
        &output,
        Options::default(),
        &Quiet,
    )
    .await
    .unwrap();
    assert_eq!(
        (summary.images, summary.installed, summary.uninstalled),
        (2, true, true)
    );
    assert_eq!(summary.probe.ios_version, "16.4.1");
    let reader = ipatool_appstore::IpaReader::open(&output).unwrap();
    let members: BTreeMap<String, Vec<u8>> = reader
        .members()
        .map(|(name, data)| (name.to_owned(), data.unwrap()))
        .collect();
    assert!(!members.contains_key("Payload/Dec.app/SC_Info/Dec.sinf"));
    assert_eq!(members["Payload/Dec.app/Dec"][64..128], [0x42; 64]);
    // The output keeps the original Info.plist; only the installed copy was patched
    // (ipadecrypt #19).
    assert_eq!(members["Payload/Dec.app/Info.plist"], info);
    assert_ne!(
        std::fs::read_to_string(device.state("uicache.log")).unwrap(),
        ""
    );
    let containers: Vec<_> =
        std::fs::read_dir(device.root().join("var/containers/Bundle/Application"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
    assert_eq!(containers.len(), 3, "uninstalled again: {containers:?}");
    remote.close().await;

    // Key login as mobile, sudo with its password; the trigger asks for a direct launch.
    let key = home.join(".ssh/id_ed25519");
    std::fs::create_dir_all(key.parent().unwrap()).unwrap();
    let status = std::process::Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "key passphrase", "-f"])
        .arg(&key)
        .status()
        .unwrap();
    assert!(status.success());
    std::fs::copy(key.with_extension("pub"), device.state("authorized_keys")).unwrap();
    // Found through ~/.ssh/config's Host entry and its default key file.
    let ssh_config = format!(
        "Host fakephone\n    HostName 127.0.0.1\n    Port {}\n    User mobile\n    IdentityAgent none\n",
        device.port
    );
    let mobile = DeviceConfig {
        host: "fakephone".into(),
        ..DeviceConfig::default()
    }
    .endpoint(Some(&ssh_config), Some(&home))
    .unwrap();
    assert_eq!((mobile.user.as_str(), mobile.port), ("mobile", device.port));
    let remote = connect(&mobile, None, Some(MOBILE_PASSWORD)).await.unwrap();
    assert!(!remote.is_root());
    device.set_config(&[("trigger_exit", 3.into())]);
    let minted = credmint::mint(&remote, Kind::Standard, Some(DSID), None)
        .await
        .unwrap();
    assert_eq!(minted, CREDENTIAL);
    assert!(device.calls().iter().any(|call| {
        call["program"].as_str().unwrap().ends_with("Trig.app/Trig") && call["uid"] == 501
    }));
    device.set_config(&[]);
    let arcade = credmint::mint(&remote, Kind::Arcade, Some(DSID), None)
        .await
        .unwrap();
    assert_eq!(arcade, ARCADE_CREDENTIAL);
    let error = credmint::mint(&remote, Kind::Arcade, Some(0x2_0000_0001), None)
        .await
        .unwrap_err();
    assert!(matches!(error, credmint::Error::NoArcadeApp), "{error}");

    // The fallback as mobile.
    let options = Options::default();
    let mobile_output = work.path().join("mobile.ipa");
    let summary = ondevice::decrypt(
        &remote,
        &source,
        "com.example.dec",
        &mobile_output,
        options,
        &Quiet,
    )
    .await
    .unwrap();
    assert!(summary.installed && summary.uninstalled);
    // The same build installed before the run is used as is and stays installed.
    device.install("3-DEC", "Dec", "com.example.dec", b"license");
    let installed = device
        .root()
        .join("var/containers/Bundle/Application/3-DEC/Dec.app");
    std::fs::create_dir_all(installed.join("Frameworks/F.framework")).unwrap();
    std::fs::write(installed.join("Frameworks/F.framework/F"), &framework).unwrap();
    let again = work.path().join("again.ipa");
    let summary = ondevice::decrypt(&remote, &source, "com.example.dec", &again, options, &Quiet)
        .await
        .unwrap();
    assert!(!summary.installed && !summary.uninstalled);
    assert!(installed.exists());
    assert_eq!(
        std::fs::read_to_string(device.state("appinst.log"))
            .unwrap()
            .lines()
            .count(),
        2
    );
    remote.close().await;

    // sudo failures (ipadecrypt #27).
    for (mode, sudo, want) in [
        ("", "wrong", "sudo password rejected"),
        (
            "notsudoer",
            MOBILE_PASSWORD,
            "mobile is not in the device's sudoers file",
        ),
        (
            "missing",
            MOBILE_PASSWORD,
            "mobile is not root and the device has no sudo",
        ),
    ] {
        std::fs::write(device.state("sudo_mode"), mode).unwrap();
        let sudo: &'static str = sudo;
        let remote = connect(&mobile, None, Some(sudo)).await.unwrap();
        let error = remote.run("true").await.unwrap_err();
        assert!(error.to_string().starts_with(want), "{mode}: {error}");
        remote.close().await;
    }
}
