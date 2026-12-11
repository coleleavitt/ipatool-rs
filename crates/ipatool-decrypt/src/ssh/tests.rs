use std::path::{Path, PathBuf};

use super::*;

const SSH_CONFIG: &str = "Host phone\n    HostName 192.168.1.20\n    Port 2200\n    User mobile\n    IdentityFile ~/.ssh/phone_key\n\nHost *\n    User fallback\n";

fn device(host: &str) -> DeviceConfig {
    DeviceConfig {
        host: host.to_owned(),
        ..DeviceConfig::default()
    }
}

#[test]
fn takes_host_entries_from_the_ssh_config() {
    let home = Path::new("/home/u");
    let endpoint = device("phone")
        .endpoint(Some(SSH_CONFIG), Some(home))
        .unwrap();
    assert_eq!(
        endpoint,
        Endpoint {
            host: "192.168.1.20".into(),
            port: 2200,
            user: "mobile".into(),
            // `~` expands with the platform's separator (`\` after the home on Windows).
            identity_files: vec![home.join(".ssh/phone_key")],
            explicit_identity: true,
            agent: super::config::default_agent(),
        }
    );
}

#[test]
fn saved_values_win_over_the_ssh_config() {
    let home = Path::new("/home/u");
    let config = DeviceConfig {
        port: Some(22),
        user: Some("root".into()),
        identity_file: Some("~/keys/id".into()),
        ..device("phone")
    };
    let endpoint = config.endpoint(Some(SSH_CONFIG), Some(home)).unwrap();
    assert_eq!(
        (
            endpoint.host.as_str(),
            endpoint.port,
            endpoint.user.as_str()
        ),
        ("192.168.1.20", 22, "root")
    );
    assert_eq!(endpoint.identity_files, [PathBuf::from("/home/u/keys/id")]);
}

#[test]
fn defaults_without_an_entry() {
    let home = Path::new("/home/u");
    let endpoint = device("10.0.0.5").endpoint(None, Some(home)).unwrap();
    assert_eq!(
        (
            endpoint.host.as_str(),
            endpoint.port,
            endpoint.user.as_str()
        ),
        ("10.0.0.5", 22, "root")
    );
    assert!(!endpoint.explicit_identity);
    assert_eq!(
        endpoint.identity_files,
        ["id_ed25519", "id_ecdsa", "id_rsa"].map(|name| home.join(".ssh").join(name))
    );
    // A `Host *` entry applies to every host.
    let endpoint = device("10.0.0.5")
        .endpoint(Some(SSH_CONFIG), Some(home))
        .unwrap();
    assert_eq!(endpoint.user, "fallback");
}

#[test]
fn takes_the_agent_from_the_ssh_config() {
    let home = Path::new("/home/u");
    let agent = |config: &str| {
        device("phone")
            .endpoint(Some(config), Some(home))
            .unwrap()
            .agent
    };
    assert_eq!(agent("Host phone\n    IdentityAgent none\n"), None);
    assert_eq!(
        agent("Host phone\n    IdentityAgent ~/.agent.sock\n"),
        Some(PathBuf::from("/home/u/.agent.sock"))
    );
}

#[test]
fn usb_connects_to_the_local_tunnel() {
    let config = DeviceConfig {
        usb: true,
        ..device("phone")
    };
    let endpoint = config.endpoint(Some(SSH_CONFIG), None).unwrap();
    assert_eq!(
        (
            endpoint.host.as_str(),
            endpoint.port,
            endpoint.user.as_str()
        ),
        ("127.0.0.1", DEFAULT_USB_PORT, "root")
    );
    assert!(!DeviceConfig::default().is_configured());
    assert!(config.is_configured());
}

#[test]
fn saves_the_device_without_secrets() {
    let config = DeviceConfig {
        port: Some(2222),
        user: Some("mobile".into()),
        udid: Some("00008030-001A2B3C4D5E6F70".into()),
        ..device("phone")
    };
    let json = serde_json::to_string(&config).unwrap();
    assert_eq!(
        json,
        r#"{"host":"phone","port":2222,"user":"mobile","udid":"00008030-001A2B3C4D5E6F70"}"#
    );
    assert_eq!(serde_json::from_str::<DeviceConfig>(&json).unwrap(), config);
    assert_eq!(
        serde_json::from_str::<DeviceConfig>("{}").unwrap(),
        DeviceConfig::default()
    );
}

#[test]
fn quotes_for_the_shell() {
    assert_eq!(shell_quote("plain"), "'plain'");
    assert_eq!(shell_quote("it's"), r"'it'\''s'");
    assert_eq!(shell_quote(""), "''");
}

fn failed(stderr: &str) -> Output {
    Output {
        stdout: Vec::new(),
        stderr: stderr.as_bytes().to_vec(),
        code: 1,
    }
}

#[test]
fn names_sudo_failures() {
    let matches = |stderr: &str, want: &str| {
        let error = check_sudo("mobile", &failed(stderr)).unwrap_err();
        assert_eq!(error.to_string(), want, "{stderr}");
    };
    // ipadecrypt #27: unc0ver has no sudo, then mobile was not a sudoer.
    matches(
        "sh: sudo: command not found",
        "mobile is not root and the device has no sudo; install sudo or log in as root",
    );
    matches(
        "mobile is not in the sudoers file.  This incident will be reported.",
        "mobile is not in the device's sudoers file; add it (visudo) or log in as root",
    );
    matches(
        "Sorry, try again.\nsudo: 1 incorrect password attempt",
        "sudo password rejected",
    );
    assert!(check_sudo("mobile", &failed("ls: cannot access x")).is_ok());
    assert!(check_sudo("root", &failed("sh: sudo: command not found")).is_ok());
}

#[test]
fn splits_stderr_into_lines() {
    let mut lines = Vec::new();
    let mut buffer = LineBuffer::default();
    let mut push = |line: &str| lines.push(line.to_owned());
    buffer.push(b"one\r\ntw", &mut push);
    buffer.push(b"o\nthree", &mut push);
    buffer.finish(&mut push);
    assert_eq!(lines, ["one", "two", "three"]);
}
