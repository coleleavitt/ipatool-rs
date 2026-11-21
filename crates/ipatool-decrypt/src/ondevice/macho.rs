//! Thin and fat Mach-O parsing for verifying decrypted output (ipadecrypt
//! `internal/macho`): `LC_ENCRYPTION_INFO`, `cryptid != 0`, and picking the slice of a fat
//! binary that matches a CPU type.

const MAGIC: u32 = 0xfeed_face;
const MAGIC_64: u32 = 0xfeed_facf;
const CIGAM: u32 = 0xcefa_edfe;
const CIGAM_64: u32 = 0xcffa_edfe;
const FAT_MAGIC: u32 = 0xcafe_babe;
const FAT_CIGAM: u32 = 0xbeba_feca;
const FAT_MAGIC_64: u32 = 0xcafe_babf;
const FAT_CIGAM_64: u32 = 0xbfba_feca;
const LC_ENCRYPTION_INFO: u32 = 0x21;
const LC_ENCRYPTION_INFO_64: u32 = 0x2c;
/// The capability bits of `cpusubtype`, ignored when matching slices.
const CPU_SUBTYPE_FEATURE_MASK: u32 = 0x00ff_ffff;

fn le32(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(data[at..at + 4].try_into().expect("four bytes"))
}

fn be32(data: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(data[at..at + 4].try_into().expect("four bytes"))
}

fn be64(data: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(data[at..at + 8].try_into().expect("eight bytes"))
}

fn magic(data: &[u8]) -> Option<u32> {
    (data.len() >= 4).then(|| le32(data, 0))
}

/// Whether `data` starts with a thin or fat Mach-O magic (`IsMagic`).
pub(crate) fn is_magic(data: &[u8]) -> bool {
    matches!(
        magic(data),
        Some(
            MAGIC
                | MAGIC_64
                | CIGAM
                | CIGAM_64
                | FAT_MAGIC
                | FAT_CIGAM
                | FAT_MAGIC_64
                | FAT_CIGAM_64
        )
    )
}

/// Whether `data` starts with a fat Mach-O magic (`IsFat`).
pub(crate) fn is_fat(data: &[u8]) -> bool {
    matches!(
        magic(data),
        Some(FAT_MAGIC | FAT_CIGAM | FAT_MAGIC_64 | FAT_CIGAM_64)
    )
}

/// A parsed `LC_ENCRYPTION_INFO(_64)` (`EncryptionInfo`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EncryptionInfo {
    /// The offset of the `cryptid` word in the slice.
    pub(crate) cryptid_offset: usize,
    pub(crate) cryptoff: usize,
    pub(crate) cryptsize: usize,
    pub(crate) cryptid: u32,
}

/// The encryption info of a thin little-endian Mach-O (`ReadEncryptionInfo`).
pub(crate) fn read_encryption_info(data: &[u8]) -> Result<EncryptionInfo, String> {
    if data.len() < 28 {
        return Err("mach_header truncated".to_owned());
    }
    let magic = le32(data, 0);
    if magic != MAGIC && magic != MAGIC_64 {
        return Err(format!("not a thin LE Mach-O magic=0x{magic:x}"));
    }
    let is_64 = magic == MAGIC_64;
    let ncmds = le32(data, 16);
    let sizeofcmds = le32(data, 20) as usize;
    let header_size = if is_64 { 32 } else { 28 };
    if header_size + sizeofcmds > data.len() {
        return Err("load commands truncated".to_owned());
    }
    let want = if is_64 {
        LC_ENCRYPTION_INFO_64
    } else {
        LC_ENCRYPTION_INFO
    };
    let mut at = header_size;
    for _ in 0..ncmds {
        if at + 8 > data.len() {
            return Err("load cmd truncated".to_owned());
        }
        let cmd = le32(data, at);
        let size = le32(data, at + 4) as usize;
        if size < 8 || size > data.len() - at {
            return Err(format!("bad cmdsize={size}"));
        }
        if cmd == want {
            if size < 20 {
                return Err("LC_ENCRYPTION_INFO truncated".to_owned());
            }
            return Ok(EncryptionInfo {
                cryptoff: le32(data, at + 8) as usize,
                cryptsize: le32(data, at + 12) as usize,
                cryptid_offset: at + 16,
                cryptid: le32(data, at + 16),
            });
        }
        at += size;
    }
    Err("no LC_ENCRYPTION_INFO load command".to_owned())
}

/// One architecture slice (`Slice`); a thin Mach-O is one slice over the whole file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Slice {
    pub(crate) cpu: u32,
    pub(crate) sub: u32,
    pub(crate) offset: usize,
    pub(crate) size: usize,
}

/// The slices of a thin or fat Mach-O (`FatSlices`).
pub(crate) fn slices(data: &[u8]) -> Result<Vec<Slice>, String> {
    match magic(data) {
        Some(magic @ (MAGIC | MAGIC_64 | CIGAM | CIGAM_64)) => {
            if data.len() < 16 {
                return Err("mach_header truncated".to_owned());
            }
            let read = if matches!(magic, CIGAM | CIGAM_64) {
                be32
            } else {
                le32
            };
            Ok(vec![Slice {
                cpu: read(data, 4),
                sub: read(data, 8),
                offset: 0,
                size: data.len(),
            }])
        }
        Some(FAT_MAGIC | FAT_CIGAM) => fat_slices(data, false),
        Some(FAT_MAGIC_64 | FAT_CIGAM_64) => fat_slices(data, true),
        Some(magic) => Err(format!("not Mach-O magic=0x{magic:x}")),
        None => Err("too short".to_owned()),
    }
}

fn fat_slices(data: &[u8], is_64: bool) -> Result<Vec<Slice>, String> {
    if data.len() < 8 {
        return Err("fat header truncated".to_owned());
    }
    let count = be32(data, 4);
    if count == 0 || count > 32 {
        return Err(format!("implausible nfat_arch={count}"));
    }
    let arch_size = if is_64 { 32 } else { 20 };
    let mut out = Vec::new();
    let mut at = 8;
    for _ in 0..count {
        if at + arch_size > data.len() {
            return Err("fat_arch truncated".to_owned());
        }
        let (offset, size) = if is_64 {
            (be64(data, at + 8), be64(data, at + 16))
        } else {
            (
                u64::from(be32(data, at + 8)),
                u64::from(be32(data, at + 12)),
            )
        };
        let (Ok(offset), Ok(size)) = (usize::try_from(offset), usize::try_from(size)) else {
            return Err("fat slice out of range".to_owned());
        };
        if offset.checked_add(size).is_none_or(|end| end > data.len()) {
            return Err("fat slice out of range".to_owned());
        }
        out.push(Slice {
            cpu: be32(data, at),
            sub: be32(data, at + 4),
            offset,
            size,
        });
        at += arch_size;
    }
    Ok(out)
}

/// The slice matching `cpu` and `sub` (ignoring capability bits) (`PickSlice`).
pub(crate) fn pick_slice(data: &[u8], cpu: u32, sub: u32) -> Result<&[u8], String> {
    slices(data)?
        .into_iter()
        .find(|slice| {
            slice.cpu == cpu
                && slice.sub & CPU_SUBTYPE_FEATURE_MASK == sub & CPU_SUBTYPE_FEATURE_MASK
        })
        .map(|slice| &data[slice.offset..slice.offset + slice.size])
        .ok_or_else(|| format!("no slice matched cputype=0x{cpu:x} cpusubtype=0x{sub:x}"))
}

/// Whether any slice has an `LC_ENCRYPTION_INFO` with `cryptid != 0` (`SliceHasCryptid`).
pub(crate) fn has_cryptid(data: &[u8]) -> Result<bool, String> {
    match magic(data) {
        Some(FAT_MAGIC | FAT_CIGAM | FAT_MAGIC_64 | FAT_CIGAM_64) => {
            for slice in slices(data)? {
                if slice.size < 4 {
                    continue;
                }
                let bytes = &data[slice.offset..slice.offset + slice.size];
                let swap = matches!(magic(bytes), Some(CIGAM | CIGAM_64));
                if thin_has_cryptid(bytes, swap)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        Some(MAGIC | MAGIC_64) => thin_has_cryptid(data, false),
        Some(CIGAM | CIGAM_64) => thin_has_cryptid(data, true),
        _ => Err("not mach-o".to_owned()),
    }
}

fn thin_has_cryptid(data: &[u8], swap: bool) -> Result<bool, String> {
    let read = if swap { be32 } else { le32 };
    if data.len() < 28 {
        return Err("mach_header truncated".to_owned());
    }
    let magic = read(data, 0);
    let is_64 = magic == MAGIC_64 || magic == CIGAM_64;
    let ncmds = read(data, 16);
    let sizeofcmds = read(data, 20) as usize;
    let header_size = if is_64 { 32 } else { 28 };
    if header_size + sizeofcmds > data.len() {
        return Err("load commands truncated".to_owned());
    }
    if ncmds > 1 << 16 {
        return Err(format!("implausible ncmds={ncmds}"));
    }
    let want = if is_64 {
        LC_ENCRYPTION_INFO_64
    } else {
        LC_ENCRYPTION_INFO
    };
    let mut at = header_size;
    for _ in 0..ncmds {
        if at + 8 > data.len() {
            return Err("load cmd truncated".to_owned());
        }
        let cmd = read(data, at);
        let size = read(data, at + 4) as usize;
        if size < 8 || size > data.len() - at {
            return Err(format!("bad cmdsize={size}"));
        }
        if cmd == want {
            if size < 20 {
                return Err("LC_ENCRYPTION_INFO truncated".to_owned());
            }
            if read(data, at + 16) != 0 {
                return Ok(true);
            }
        }
        at += size;
    }
    Ok(false)
}
