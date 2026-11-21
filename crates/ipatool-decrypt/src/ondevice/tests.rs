use std::collections::BTreeMap;
use std::path::Path;

use super::device::{classify_jailbreak, device_family_from_model, parse_probe};
use super::events::{Frames, Progress, parse_event};
use super::ipa::{self, compare_versions, is_excluded};
use super::*;
use crate::testutil;

fn plist_xml(entries: &[(&str, plist::Value)]) -> Vec<u8> {
    let dictionary: plist::Dictionary = entries
        .iter()
        .map(|(key, value)| ((*key).to_owned(), value.clone()))
        .collect();
    let mut out = Vec::new();
    plist::to_writer_xml(&mut out, &plist::Value::Dictionary(dictionary)).unwrap();
    out
}

fn info(min_os: &str, families: &[u64]) -> Vec<u8> {
    plist_xml(&[
        ("CFBundleIdentifier", "com.example.app".into()),
        ("CFBundleShortVersionString", "2.1".into()),
        ("CFBundleExecutable", "App".into()),
        ("MinimumOSVersion", min_os.into()),
        (
            "UIDeviceFamily",
            plist::Value::Array(
                families
                    .iter()
                    .map(|&family| plist::Value::Integer(family.into()))
                    .collect(),
            ),
        ),
    ])
}

fn write(dir: &Path, name: &str, entries: &[(&str, &[u8])]) -> std::path::PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, testutil::zip(entries)).unwrap();
    path
}

fn members(path: &Path) -> BTreeMap<String, Vec<u8>> {
    let reader = ipatool_appstore::IpaReader::open(path).unwrap();
    reader
        .members()
        .map(|(name, data)| (name.to_owned(), data.unwrap()))
        .collect()
}

fn info_of(path: &Path) -> plist::Dictionary {
    let data = members(path).remove("Payload/App.app/Info.plist").unwrap();
    plist::from_bytes(&data).unwrap()
}

#[test]
fn parses_helper_events() {
    let event = parse_event(
        r#"  @evt event=image.done kind=main name="My App" msg="decrypted My App" bad =x"#,
    )
    .unwrap();
    assert_eq!(event.name, "image.done");
    assert_eq!(event.attr("name"), "My App");
    assert_eq!(event.attr("msg"), "decrypted My App");
    assert_eq!(event.attr("missing"), "");
    assert!(parse_event("dyld: something else").is_none());
}

#[test]
fn renders_helper_progress() {
    let mut progress = Progress::default();
    let update =
        progress.handle(&parse_event("@evt event=bundle.begin src=/var/x/App.app msg=hi").unwrap());
    assert_eq!(
        (update.spin.as_str(), update.note.as_str()),
        ("decrypting App.app", "")
    );
    for kind in ["main", "framework", "framework", "plugin"] {
        progress
            .handle(&parse_event(&format!("@evt event=image.done kind={kind} msg=ok")).unwrap());
    }
    assert_eq!(
        progress.summary(),
        "decrypted 4 image(s): 1 main, 2 framework, 1 other"
    );
    // Diagnostics are quiet; an event without msg shows its attributes.
    assert_eq!(
        progress
            .handle(&parse_event("@evt event=done msg=finished").unwrap())
            .note,
        ""
    );
    assert_eq!(
        progress
            .handle(&parse_event("@evt event=odd level=info a=1").unwrap())
            .note,
        r#"event=odd a="1""#
    );
}

fn frame(path: &str, body: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(path.len()).unwrap().to_be_bytes().to_vec();
    out.extend_from_slice(path.as_bytes());
    out.extend_from_slice(&u64::try_from(body.len()).unwrap().to_be_bytes());
    out.extend_from_slice(body);
    out
}

#[tokio::test]
async fn parses_frames_across_chunks() {
    use tokio::io::AsyncWriteExt as _;
    let stream = [
        frame("Payload/App.app/App", b"main binary"),
        frame("Payload/App.app/Frameworks/F.framework/F", b""),
    ]
    .concat();
    let mut frames = Frames::default();
    for chunk in stream.chunks(3) {
        frames.write_all(chunk).await.unwrap();
    }
    frames.finish().unwrap();
    assert_eq!(frames.records["Payload/App.app/App"], b"main binary");
    assert_eq!(
        frames.records["Payload/App.app/Frameworks/F.framework/F"],
        b""
    );

    let mut truncated = Frames::default();
    truncated.write_all(&stream[..10]).await.unwrap();
    assert!(truncated.finish().is_err());
    let mut invalid = Frames::default();
    assert!(invalid.write_all(&[0, 0, 0, 0]).await.is_err());
    assert!(
        Frames::default()
            .write_all(&[0, 0, 0x20, 0x01])
            .await
            .is_err()
    );
}

#[test]
fn classifies_the_device() {
    assert_eq!(
        classify_jailbreak("link=/private/preboot/ABC/dopamine-x1/procursus vjb=1"),
        "Dopamine"
    );
    assert_eq!(
        classify_jailbreak("link=/var/.jbroot-1234 vjb=1"),
        "Dopamine"
    );
    assert_eq!(
        classify_jailbreak("link=/private/preboot/ABC/jb-xyz/procursus vjb=1"),
        "palera1n"
    );
    assert_eq!(classify_jailbreak("link= vjb=1"), "rootless?");
    assert_eq!(classify_jailbreak("link= vjb=0"), "unknown");
    assert_eq!(device_family_from_model("iPod9,1"), 1);
    assert_eq!(device_family_from_model("iPad7,3"), 2);
    assert_eq!(device_family_from_model("AppleTV5,3"), 0);
    let probe = parse_probe(
        "16.4.1\niPhone10,6\n02\nJB link=/private/preboot/X/dopamine-1/procursus vjb=1\n",
    );
    assert_eq!(
        probe,
        device::Probe {
            ios_version: "16.4.1".into(),
            arch: "arm64e".into(),
            model: "iPhone10,6".into(),
            device_family: 1,
            jailbreak: "Dopamine".into(),
        }
    );
    assert_eq!(parse_probe("15.0\n\n").arch, "arm64");
}

#[test]
fn compares_versions_like_go() {
    use std::cmp::Ordering::{Equal, Greater, Less};
    assert_eq!(compare_versions("17.0", "16.4.1"), Greater);
    assert_eq!(compare_versions("16.4", "16.4.0"), Equal);
    assert_eq!(compare_versions("9", "10"), Less);
    assert_eq!(compare_versions("x.2", "0.2"), Equal);
}

#[test]
fn excludes_what_the_device_zip_leaves_out() {
    for name in [
        "iTunesMetadata.plist",
        "Payload/iTunesArtwork",
        "Payload/META-INF/x",
        "Payload/App.app/SC_Info/App.sinf",
        "Payload/App.app/App.dSYM/x",
        "Payload/App.app/Watch/W.app/W",
        "Payload/App.app/Frameworks/F.framework/BCSymbolMaps/x",
    ] {
        assert!(is_excluded(name, false), "{name}");
    }
    assert!(!is_excluded("Payload/App.app/Watch/W.app/W", true));
    assert!(!is_excluded("Payload/App.app/App", false));
    // Only segments inside the .app count.
    assert!(!is_excluded("Payload/Watch", false));
}

#[test]
fn patches_info_plist_for_the_device_and_keeps_the_source() {
    let dir = tempfile::tempdir().unwrap();
    let binary = testutil::macho(1, 0xaa);
    let source = write(
        dir.path(),
        "app.ipa",
        &[
            ("Payload/App.app/Info.plist", &info("17.0", &[2])),
            ("Payload/App.app/App", &binary),
            ("Payload/App.app/Watch/W.app/W", b"watch"),
        ],
    );
    let patched = dir.path().join("patched.ipa");
    let error = ipa::patch_for_install(&source, &patched, "16.4.1", 1, false).unwrap_err();
    assert_eq!(
        error.to_string(),
        "app supports device family [2], device is 1 (iPhone)"
    );
    assert!(!patched.exists());

    let result = ipa::patch_for_install(&source, &patched, "16.4.1", 1, true).unwrap();
    assert_eq!(result.previous_min_os.as_deref(), Some("17.0"));
    assert_eq!(result.device_family, Some((vec![2], vec![2, 1])));
    assert_eq!(result.watch_removed, 1);
    let patched_info = info_of(&patched);
    assert_eq!(patched_info["MinimumOSVersion"].as_string(), Some("16.4.1"));
    assert_eq!(members(&patched).len(), 2);
    // The source is untouched, so the assembled output keeps the original Info.plist
    // (ipadecrypt #19).
    assert_eq!(
        info_of(&source)["MinimumOSVersion"].as_string(),
        Some("17.0")
    );

    let unchanged = write(
        dir.path(),
        "ok.ipa",
        &[("Payload/App.app/Info.plist", &info("15.0", &[1, 2]))],
    );
    let none = dir.path().join("none.ipa");
    assert!(
        !ipa::patch_for_install(&unchanged, &none, "16.4.1", 1, false)
            .unwrap()
            .changed()
    );
    assert!(!none.exists());
}

#[test]
fn reads_the_app_identity_and_main_executable() {
    let dir = tempfile::tempdir().unwrap();
    let source = write(
        dir.path(),
        "app.ipa",
        &[
            ("Payload/App.app/Info.plist", &info("15.0", &[1])),
            ("Payload/App.app/App", b"binary"),
        ],
    );
    assert_eq!(
        ipa::app_info(&source).unwrap(),
        ("com.example.app".to_owned(), "2.1".to_owned())
    );
    let (executable, digest) = ipa::main_executable_sha256(&source).unwrap();
    assert_eq!(executable, "App");
    assert_eq!(
        digest,
        crate::hex(&<sha2::Sha256 as sha2::Digest>::digest(b"binary"))
    );
}

#[test]
fn assembles_and_verifies_the_decrypted_ipa() {
    let dir = tempfile::tempdir().unwrap();
    let encrypted = testutil::macho(1, 0xaa);
    let source = write(
        dir.path(),
        "app.ipa",
        &[
            ("Payload/App.app/Info.plist", &info("15.0", &[1])),
            ("Payload/App.app/App", &encrypted),
            ("Payload/App.app/SC_Info/App.sinf", b"license"),
            ("Payload/App.app/Watch/W.app/W", b"watch"),
            ("iTunesMetadata.plist", b"metadata"),
        ],
    );
    let decrypted = testutil::macho(0, 0x42);
    let output = dir.path().join("out.ipa");
    let records = BTreeMap::from([
        ("Payload/App.app/App".to_owned(), decrypted.clone()),
        (
            "Payload/App.app/SC_Info/App.sinf".to_owned(),
            b"dropped".to_vec(),
        ),
    ]);
    ipa::assemble(&source, &output, &records, false).unwrap();
    let out = members(&output);
    assert_eq!(
        out.keys().collect::<Vec<_>>(),
        ["Payload/App.app/App", "Payload/App.app/Info.plist"]
    );
    assert_eq!(out["Payload/App.app/App"], decrypted);

    let result = ipa::verify(&output, Some(&source), false).unwrap();
    assert!(result.ok(), "{result:?}");
    assert_eq!((result.verification.scanned, result.compared), (1, 1));

    // Still encrypted, zero-filled, or the ciphertext with cryptid cleared.
    // The cryptid word follows the 32-byte header and four words of the command.
    let mut cleared = encrypted.clone();
    cleared[48..52].fill(0);
    let cases: [(&str, Vec<u8>, &str); 3] = [
        ("still", encrypted.clone(), "still"),
        (
            "zero",
            testutil::macho(0, 0),
            "crypt region is all zeros (decrypt produced no plaintext)",
        ),
        (
            "same",
            cleared,
            "crypt region byte-equal to source ciphertext (cryptid zeroed without decrypting)",
        ),
    ];
    for (name, binary, want) in cases {
        let bad = dir.path().join(format!("{name}.ipa"));
        ipa::assemble(
            &source,
            &bad,
            &BTreeMap::from([("Payload/App.app/App".to_owned(), binary)]),
            false,
        )
        .unwrap();
        let result = ipa::verify(&bad, Some(&source), false).unwrap();
        assert!(!result.ok(), "{name}");
        if want == "still" {
            assert_eq!(result.verification.still_encrypted, ["Payload/App.app/App"]);
        } else {
            assert_eq!(result.mismatches[0].reason, want, "{name}");
        }
    }
    // Without the source the zero fill is caught by the source-free check.
    let zero = dir.path().join("zero.ipa");
    assert_eq!(
        ipa::verify(&zero, None, false)
            .unwrap()
            .verification
            .all_zero_crypt,
        ["Payload/App.app/App"]
    );
}

#[test]
fn decides_when_the_device_takes_over() {
    let verification = |still: usize, zero: usize| crate::Verification {
        scanned: still + zero,
        still_encrypted: vec!["a".into(); still],
        all_zero_crypt: vec!["b".into(); zero],
        skipped: Vec::new(),
    };
    assert!(offline_failure_needs_device(
        &crate::Error::NoArcadeCredential
    ));
    assert!(offline_failure_needs_device(&crate::Error::Verify(
        verification(1, 0)
    )));
    assert!(!offline_failure_needs_device(&crate::Error::Verify(
        verification(1, 1)
    )));
    assert!(offline_failure_needs_device(&crate::Error::Format(
        "unsupported SUPF format".into()
    )));
    let wrong_account = crate::Error::Binary {
        path: "Payload/App.app/App".into(),
        source: Box::new(crate::Error::Format(
            "credential does not decode this SINF priv record".into(),
        )),
    };
    assert!(!offline_failure_needs_device(&wrong_account));
    assert!(!offline_failure_needs_device(&crate::Error::OutputExists(
        "x".into()
    )));
    assert!(Uninstall::IfInstalled.decide(true));
    assert!(!Uninstall::IfInstalled.decide(false));
    assert!(Uninstall::Always.decide(false));
    assert!(!Uninstall::Never.decide(true));
}
