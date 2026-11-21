//! Builders for the unit tests: stored zip archives, Mach-Os and SINF licenses.

use aes::Aes128;
use aes::cipher::block_padding::NoPadding;
use aes::cipher::{BlockModeEncrypt, KeyIvInit};
use md5::{Digest as _, Md5};

/// A zip archive with `entries` stored uncompressed.
pub(crate) fn zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let offset = u32::try_from(out.len()).expect("small archive");
        let crc = crc32fast::hash(data);
        let size = u32::try_from(data.len()).expect("small entry");
        let name_len = u16::try_from(name.len()).expect("short name");
        let common = |out: &mut Vec<u8>| {
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&0u16.to_le_bytes()); // stored
            out.extend_from_slice(&0u32.to_le_bytes()); // time and date
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&name_len.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra
        };
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        common(&mut out);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes()); // version made by
        common(&mut central);
        central.extend_from_slice(&[0; 6]); // comment length, disk, internal attributes
        central.extend_from_slice(&0u32.to_le_bytes()); // external attributes
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let central_offset = u32::try_from(out.len()).expect("small archive");
    let central_size = u32::try_from(central.len()).expect("small archive");
    let count = u16::try_from(entries.len()).expect("few entries");
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&central_size.to_le_bytes());
    out.extend_from_slice(&central_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// The arm64 CPU type.
pub(crate) const ARM64: u32 = 0x0100_000c;
/// Where [`macho`] puts its encrypted region.
pub(crate) const CRYPTOFF: usize = 64;
/// The size of [`macho`]'s encrypted region.
pub(crate) const CRYPTSIZE: usize = 64;

/// A thin arm64 Mach-O of 192 bytes with one `LC_ENCRYPTION_INFO_64` over bytes 64..128,
/// filled with `fill`, and 0x5a after it.
pub(crate) fn macho(cryptid: u32, fill: u8) -> Vec<u8> {
    let mut data = Vec::new();
    for word in [0xfeed_facf, ARM64, 0, 2, 1, 24, 0, 0] {
        data.extend_from_slice(&u32::to_le_bytes(word));
    }
    for word in [
        0x2c,
        24,
        u32::try_from(CRYPTOFF).expect("small"),
        u32::try_from(CRYPTSIZE).expect("small"),
        cryptid,
        0,
    ] {
        data.extend_from_slice(&u32::to_le_bytes(word));
    }
    data.resize(CRYPTOFF, 0);
    data.resize(CRYPTOFF + CRYPTSIZE, fill);
    data.resize(192, 0x5a);
    data
}

fn atom(kind: [u8; 4], body: &[u8]) -> Vec<u8> {
    let size = u32::try_from(body.len() + 8).expect("small atom");
    let mut out = size.to_be_bytes().to_vec();
    out.extend_from_slice(&kind);
    out.extend_from_slice(body);
    out
}

/// A SINF whose `priv` record `credential` decodes, with the given `user` atom and a
/// `key ` atom starting with `key0` (4 for Apple Arcade).
pub(crate) fn sinf(credential: [u8; 16], user: [u8; 4], key0: u8) -> Vec<u8> {
    let name = b"Test User\0\0\0";
    let iviv = [0x11u8; 16];
    let mut clear = vec![0u8; 448];
    clear[..4].copy_from_slice(b"itun");
    clear[20..24].copy_from_slice(b"key ");
    clear[44..48].copy_from_slice(b"iviv");
    let mut hasher = Md5::new();
    hasher.update(&name[..9]);
    hasher.update(iviv);
    let iv: [u8; 16] = hasher.finalize().into();
    let key = credential.map(|byte| byte ^ b'0');
    let private = cbc::Encryptor::<Aes128>::new(&key.into(), &iv.into())
        .encrypt_padded_vec::<NoPadding>(&clear);
    let schi = [
        atom(*b"user", &user),
        atom(*b"key ", &[key0, 0, 0, 1]),
        atom(*b"iviv", &iviv),
        atom(*b"name", name),
        atom(*b"priv", &private),
    ]
    .concat();
    atom(
        *b"sinf",
        &[atom(*b"frma", b"game"), atom(*b"schi", &schi)].concat(),
    )
}
