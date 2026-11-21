use super::arcade;
use super::sinf::{
    fairplay_device_id, is_arcade, normalize_udid, sinf_field, supported_sinf, valid_license,
};
use super::*;
use crate::testutil;

const CREDENTIAL: [u8; 16] = *b"0123456789abcdef";

#[test]
fn reads_the_fields_of_a_license() {
    let sinf = testutil::sinf(CREDENTIAL, [0, 0, 0x30, 0x39], 1);
    assert_eq!(sinf_field(&sinf, *b"user").unwrap(), [0, 0, 0x30, 0x39]);
    assert!(supported_sinf(&sinf));
    assert!(valid_license(&sinf).is_ok());
    assert!(!is_arcade(&sinf));
    assert!(is_arcade(&testutil::sinf(CREDENTIAL, [0; 4], 4)));
    assert!(crate::core::derive_work16(&CREDENTIAL, &sinf).is_ok());
}

#[test]
fn rejects_malformed_licenses() {
    let sinf = testutil::sinf(CREDENTIAL, [0; 4], 1);
    // A truncated outer atom.
    assert!(valid_license(&sinf[..sinf.len() - 1]).is_err());
    assert!(!supported_sinf(&sinf[..sinf.len() - 1]));
    // Trailing bytes after the one SINF atom.
    let mut trailing = sinf.clone();
    trailing.extend_from_slice(&[0, 0, 0, 8, b'f', b'r', b'e', b'e']);
    assert_eq!(
        valid_license(&trailing).unwrap_err(),
        "expected one complete SINF atom"
    );
    assert!(sinf_field(&sinf, *b"none").is_err());
    assert_eq!(
        valid_license(&vec![0; MAX]).unwrap_err(),
        "SINF is too large"
    );
}

const MAX: usize = sinf::MAX_SINF_BYTES + 1;

#[test]
fn maps_udids_to_fairplay_device_ids() {
    // A modern UDID gets retrieve.py's fixed prefix; a legacy one is its own bytes.
    assert_eq!(
        crate::hex(&fairplay_device_id("00008030-001A2B3C4D5E6F70").unwrap()),
        "6097a4b0c20a0a9f00008030001a2b3c4d5e6f70"
    );
    let legacy = "0123456789abcdef0123456789abcdef01234567";
    assert_eq!(crate::hex(&fairplay_device_id(legacy).unwrap()), legacy);
    assert_eq!(
        normalize_udid(" ABCDEF01-0123456789ABCDEF ").unwrap(),
        "abcdef01-0123456789abcdef"
    );
    for bad in [
        "",
        "1234",
        "00008030-001A2B3C4D5E6F7",
        "g123456789abcdef0123456789abcdef01234567",
    ] {
        assert!(normalize_udid(bad).is_err(), "{bad}");
    }
}

#[test]
fn parses_process_listings() {
    let listing = b"  PID COMM\n    1 /sbin/launchd\n  412 /usr/sbin/fairplayd.H2\n  900 /var/containers/Bundle/Application/X/My App.app/My App\nnot a line\n";
    assert_eq!(
        parse_processes(listing),
        [
            (1, "/sbin/launchd".to_owned()),
            (412, "/usr/sbin/fairplayd.H2".to_owned()),
            (
                900,
                "/var/containers/Bundle/Application/X/My App.app/My App".to_owned()
            ),
        ]
    );
}

/// A `fairplayd` image with one table: 256 rows of 16 bytes, each the first row XOR a
/// per-row constant.
fn image_with_table(first: [u8; 16]) -> Vec<u8> {
    let mut image = vec![0u8; 64];
    for row in 0..=255u8 {
        image.extend(first.iter().map(|byte| byte ^ row.wrapping_mul(37)));
    }
    image.extend_from_slice(&[0; 64]);
    image
}

/// The block bytes `arcade-capture.ios` would hold for `credential` at `offset`.
fn block_with(
    credential: [u8; 16],
    mask: [u8; 16],
    offset: usize,
    base: u8,
    len: usize,
) -> Vec<u8> {
    let mut block: Vec<u8> = (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect();
    for (i, &byte) in credential.iter().enumerate() {
        let odd = u8::try_from(2 * i + 1).unwrap();
        let value = (byte ^ 0x30)
            .wrapping_mul(odd)
            .wrapping_add(u8::try_from(i).unwrap());
        block[offset + i] = value ^ mask[(offset + i) & 15] ^ base;
    }
    block
}

#[test]
fn finds_the_table_masks_of_fairplayd() {
    let first = [
        3, 9, 27, 81, 243, 17, 51, 153, 203, 97, 35, 105, 59, 177, 19, 57,
    ];
    let masks = arcade::table_masks(&image_with_table(first));
    let want: [u8; 16] = first.map(|byte| byte ^ first[0]);
    assert!(masks.contains(&want), "{masks:?}");
    assert_eq!(arcade::table_masks(&[0x42; 8192]), Vec::<[u8; 16]>::new());
}

#[test]
fn recovers_the_arcade_credential_from_a_block() {
    let first = [
        3, 9, 27, 81, 243, 17, 51, 153, 203, 97, 35, 105, 59, 177, 19, 57,
    ];
    let mask = first.map(|byte| byte ^ first[0]);
    let sinf = testutil::sinf(CREDENTIAL, [0; 4], 4);
    let image = image_with_table(first);
    let blocks = [
        vec![0; 32],
        block_with(CREDENTIAL, mask, 5, 0x77, 48),
        vec![0; 32],
    ];
    assert_eq!(
        arcade::credential(&blocks, &sinf, &image).unwrap(),
        CREDENTIAL
    );
    let empty = [vec![0; 32], vec![0; 32], vec![0; 32]];
    assert_eq!(
        arcade::credential(&empty, &sinf, &image).unwrap_err(),
        "no Arcade credential found in the captured blocks"
    );
    assert_eq!(
        arcade::credential(&blocks, &sinf, &[0; 8192]).unwrap_err(),
        "no Arcade table masks found in fairplayd"
    );
}
