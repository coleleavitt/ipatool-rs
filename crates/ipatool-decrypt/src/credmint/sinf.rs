//! SINF license parsing for picking the trigger app (ipadecrypt `credmint/sinf.go`, a port
//! of `retrieve.py`'s `children`, `sinf_field`, `supported_sinf`, `license_sinf` and
//! `fairplay_device_id`).

/// The largest SINF read from the device (ipadecrypt `maxSinfBytes`).
pub(crate) const MAX_SINF_BYTES: usize = 1 << 20;

struct Atom {
    tag: [u8; 4],
    start: usize,
    end: usize,
}

fn be32(data: &[u8], at: usize) -> usize {
    let mut word = [0u8; 4];
    word.copy_from_slice(&data[at..at + 4]);
    u32::from_be_bytes(word) as usize
}

/// The atoms in `data[start..end]` (`retrieve.py` `children`).
fn children(data: &[u8], start: usize, end: usize) -> Result<Vec<Atom>, String> {
    let mut atoms = Vec::new();
    let mut at = start;
    while at < end {
        if at + 8 > end {
            return Err("truncated SINF atom".to_owned());
        }
        let size = be32(data, at);
        if size < 8 || at + size > end {
            return Err("invalid SINF atom size".to_owned());
        }
        let mut tag = [0u8; 4];
        tag.copy_from_slice(&data[at + 4..at + 8]);
        atoms.push(Atom {
            tag,
            start: at + 8,
            end: at + size,
        });
        at += size;
    }
    Ok(atoms)
}

fn only<'a>(atoms: &'a [Atom], tag: [u8; 4], what: &str) -> Result<&'a Atom, String> {
    let mut found = atoms.iter().filter(|atom| atom.tag == tag);
    match (found.next(), found.next()) {
        (Some(atom), None) => Ok(atom),
        _ => Err(format!("expected one SINF {what}")),
    }
}

/// The bytes of the one `schi` field tagged `tag` (`retrieve.py` `sinf_field`).
pub(crate) fn sinf_field(sinf: &[u8], tag: [u8; 4]) -> Result<&[u8], String> {
    let root = children(sinf, 0, sinf.len())?;
    if root.len() != 1 || &root[0].tag != b"sinf" {
        return Err("expected one complete SINF atom".to_owned());
    }
    let inner = children(sinf, root[0].start, root[0].end)?;
    let schi = only(&inner, *b"schi", "schi container")?;
    let fields = children(sinf, schi.start, schi.end)?;
    let field = only(
        &fields,
        tag,
        &format!("{:?} field", String::from_utf8_lossy(&tag)),
    )?;
    Ok(&sinf[field.start..field.end])
}

/// Whether the retriever handles this license format (`retrieve.py` `supported_sinf`).
pub(crate) fn supported_sinf(sinf: &[u8]) -> bool {
    let field = |tag| sinf_field(sinf, tag).ok();
    let (Some(private), Some(_), Some(user), Some(key), Some(iviv)) = (
        field(*b"priv"),
        field(*b"name"),
        field(*b"user"),
        field(*b"key "),
        field(*b"iviv"),
    ) else {
        return false;
    };
    let private_ok = private.len() == 448
        || (private.len() == 440 && private[432..].iter().all(|&byte| byte == 0));
    user.len() == 4 && key.len() == 4 && iviv.len() == 16 && private_ok
}

/// Checks that `sinf` is one complete, supported SINF atom (`retrieve.py`
/// `license_sinf`).
pub(crate) fn valid_license(sinf: &[u8]) -> Result<(), String> {
    if sinf.len() > MAX_SINF_BYTES {
        return Err("SINF is too large".to_owned());
    }
    children(sinf, 0, sinf.len())?;
    if sinf.len() < 8 || &sinf[4..8] != b"sinf" || be32(sinf, 0) != sinf.len() {
        return Err("expected one complete SINF atom".to_owned());
    }
    if !supported_sinf(sinf) {
        return Err("license format is not supported".to_owned());
    }
    Ok(())
}

/// Whether `sinf` is an Apple Arcade license: its `key ` atom starts with 4.
pub(crate) fn is_arcade(sinf: &[u8]) -> bool {
    sinf_field(sinf, *b"key ").is_ok_and(|key| key.first() == Some(&4))
}

/// A USB UDID, lowercased: 40 hex digits, or 8 and 16 hex digits around a dash
/// (ipadecrypt `normalizeUDID`).
pub(crate) fn normalize_udid(value: &str) -> Result<String, String> {
    let value = value.trim().to_ascii_lowercase();
    let hex =
        |part: &str, len| part.len() == len && part.bytes().all(|byte| byte.is_ascii_hexdigit());
    let valid = match value.split_once('-') {
        Some((head, tail)) => hex(head, 8) && hex(tail, 16),
        None => hex(&value, 40),
    };
    if valid {
        Ok(value)
    } else {
        Err("device UDID must be 40 hex digits or 8-16 hex digits".to_owned())
    }
}

/// The device's 20-byte `FairPlay` identity for a UDID (`retrieve.py`
/// `fairplay_device_id`): a modern `8-16` UDID gets a fixed 8-byte prefix.
pub(crate) fn fairplay_device_id(udid: &str) -> Result<Vec<u8>, String> {
    let udid = normalize_udid(udid)?;
    let digits = match udid.split_once('-') {
        Some((head, tail)) => format!("6097a4b0c20a0a9f{head}{tail}"),
        None => udid,
    };
    Ok((0..digits.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&digits[at..at + 2], 16).expect("validated hex digits"))
        .collect())
}
