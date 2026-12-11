use std::collections::BTreeMap;

use sha2::{Digest as _, Sha256};

use super::*;

const SHA256SUMS: &str = include_str!("../../device/SHA256SUMS");

fn le32(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(data[at..at + 4].try_into().unwrap())
}

fn be32(data: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(data[at..at + 4].try_into().unwrap())
}

/// The XML entitlements (slot 5) of an embedded signature superblob.
fn signature_entitlements(blob: &[u8]) -> plist::Dictionary {
    assert_eq!(be32(blob, 0), 0xfade_0cc0, "embedded signature");
    let start = (0..be32(blob, 8) as usize)
        .find(|index| be32(blob, 12 + 8 * index) == 5)
        .map(|index| be32(blob, 16 + 8 * index) as usize)
        .expect("an entitlements slot");
    assert_eq!(be32(blob, start), 0xfade_7171);
    let len = be32(blob, start + 4) as usize;
    plist::from_bytes(&blob[start + 8..start + len]).unwrap()
}

/// The platform load command and the XML entitlements of a signed thin Mach-O.
fn inspect(data: &[u8]) -> (u32, (u32, u32), plist::Dictionary) {
    assert_eq!(le32(data, 0), 0xfeed_facf, "thin 64-bit Mach-O");
    assert_eq!(le32(data, 4), 0x0100_000c, "arm64");
    assert_eq!(le32(data, 12), 2, "MH_EXECUTE");
    let mut at = 32;
    let mut version = None;
    let mut entitlements = None;
    for _ in 0..le32(data, 16) {
        let (cmd, size) = (le32(data, at), le32(data, at + 4) as usize);
        match cmd {
            // LC_VERSION_MIN_IPHONEOS: version, sdk.
            0x25 => version = Some((0x25, (le32(data, at + 8), le32(data, at + 12)))),
            // LC_BUILD_VERSION: platform, minos, sdk.
            0x32 => {
                assert_eq!(le32(data, at + 8), 2, "PLATFORM_IOS");
                version = Some((0x32, (le32(data, at + 12), le32(data, at + 16))));
            }
            // LC_CODE_SIGNATURE: the superblob, whose slot 5 is the entitlements plist.
            0x1d => {
                entitlements = Some(signature_entitlements(&data[le32(data, at + 8) as usize..]));
            }
            // The other load commands say nothing about the target or entitlements.
            _ => {}
        }
        at += size;
    }
    let (kind, version) = version.expect("a deployment target");
    (kind, version, entitlements.expect("entitlements"))
}

/// `key=value` lines, sorted; arrays of strings as `[a,b]`.
fn render(entitlements: &plist::Dictionary) -> Vec<String> {
    let mut lines: Vec<String> = entitlements
        .iter()
        .map(|(key, value)| {
            let value = match value {
                plist::Value::Boolean(flag) => flag.to_string(),
                plist::Value::Array(items) => format!(
                    "[{}]",
                    items
                        .iter()
                        .filter_map(plist::Value::as_string)
                        .collect::<Vec<_>>()
                        .join(",")
                ),
                other => panic!("unexpected entitlement value {other:?}"),
            };
            format!("{key}={value}")
        })
        .collect();
    lines.sort_unstable();
    lines
}

#[test]
fn embedded_files_match_the_checksums() {
    let embedded: BTreeMap<&str, &[u8]> = MINT_BUNDLE
        .iter()
        .map(|file| (file.name, file.data))
        .chain([("ipadecrypt-helper-arm64", HELPER)])
        .collect();
    let mut listed = 0;
    for line in SHA256SUMS.lines() {
        let (sum, name) = line.split_once("  ").unwrap();
        let digest = Sha256::digest(embedded[name]);
        assert_eq!(crate::hex(&digest), sum, "{name}");
        listed += 1;
    }
    assert_eq!(listed, embedded.len());
}

#[test]
fn mint_programs_target_ios_10_with_their_entitlements() {
    // fairplay-decrypt's *.entitlements.plist at d81d98b (arcade-capture's from ipadecrypt's
    // patch), as built by scripts/build-credential-tools.sh.
    let observer = [
        "com.apple.private.security.container-required=false",
        "com.apple.private.thread-set-state=true",
        "get-task-allow=true",
        "platform-application=true",
        "task_for_pid-allow=true",
    ];
    let expected: [(&[u8], &[&str]); 4] = [
        (CREDENTIAL, &observer),
        (
            DRIVER,
            &[
                "com.apple.private.FairPlayIOKitUserClient.access=true",
                "com.apple.private.security.container-required=false",
                "com.apple.security.iokit-user-client-class=[com_apple_driver_FairPlayIOKitUserClient]",
                "get-task-allow=true",
                "platform-application=true",
            ],
        ),
        (
            TRIGGER,
            &[
                "com.apple.private.security.container-required=false",
                "com.apple.private.skip-library-validation=true",
                "platform-application=true",
            ],
        ),
        (ARCADE_CAPTURE, &observer),
    ];
    for (data, want) in expected {
        let (kind, (minimum, _), entitlements) = inspect(data);
        assert_eq!(
            (kind, minimum),
            (0x25, 0x000a_0000),
            "LC_VERSION_MIN_IPHONEOS 10.0"
        );
        assert_eq!(render(&entitlements), want);
    }
}

#[test]
fn helper_targets_ios_14_with_its_entitlements() {
    let (kind, (minimum, _), entitlements) = inspect(HELPER);
    assert_eq!(
        (kind, minimum),
        (0x32, 0x000e_0000),
        "LC_BUILD_VERSION iOS 14.0"
    );
    // ipadecrypt's helper/entitlements.plist at 7c82f86.
    assert_eq!(
        render(&entitlements),
        [
            "com.apple.private.cs.debugger=true",
            "com.apple.private.security.no-container=true",
            "com.apple.private.security.no-sandbox=true",
            "com.apple.springboard.launchapplications=true",
            "platform-application=true",
            "task_for_pid-allow=true",
        ]
    );
}
