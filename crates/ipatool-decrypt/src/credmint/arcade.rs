//! Recovering the Apple Arcade credential from `arcade-capture.ios`'s buffer snapshots
//! (ipadecrypt `credmint/arcade.go`, a port of `retrieve.py`'s `arcade_table_masks` and
//! `arcade_credential`).

use crate::core::derive_work16;

/// `INVERSES[i]` is the multiplicative inverse of `2i+1` modulo 256.
const INVERSES: [u8; 16] = {
    let mut inverses = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        #[expect(clippy::cast_possible_truncation, reason = "2i+1 < 32")]
        let odd = (2 * i + 1) as u8;
        let mut candidate: u8 = 1;
        while odd.wrapping_mul(candidate) != 1 {
            candidate = candidate.wrapping_add(2);
        }
        inverses[i] = candidate;
        i += 1;
    }
    inverses
};

fn distinct_bytes(bytes: &[u8]) -> usize {
    let mut seen = [false; 256];
    bytes
        .iter()
        .filter(|&&byte| !std::mem::replace(&mut seen[usize::from(byte)], true))
        .count()
}

/// The 256x16-byte tables in the `fairplayd` image whose rows are all one row
/// XOR a per-row constant; for each, its first row XOR its first byte.
pub(crate) fn table_masks(image: &[u8]) -> Vec<[u8; 16]> {
    let mut masks = Vec::new();
    let mut offset = 0;
    while offset + 4096 <= image.len() {
        let at = offset;
        offset += 1;
        let delta = image[at] ^ image[at + 16];
        if image[at + 1] ^ image[at + 17] != delta || image[at + 2] ^ image[at + 18] != delta {
            continue;
        }
        let first = &image[at..at + 16];
        if distinct_bytes(first) < 8 {
            continue;
        }
        let second_row = (3..16).all(|i| image[at + i] ^ image[at + 16 + i] == delta);
        let table = second_row
            && (2..256).all(|row| {
                let start = at + row * 16;
                let row_delta = image[start] ^ first[0];
                (1..16).all(|i| image[start + i] ^ first[i] == row_delta)
            });
        if !table {
            continue;
        }
        let mut mask = [0u8; 16];
        for (dst, &byte) in mask.iter_mut().zip(first) {
            *dst = byte ^ first[0];
        }
        masks.push(mask);
    }
    masks
}

/// One candidate credential: the 16 block bytes at `offset`, unmasked and unscrambled.
fn candidate(window: &[u8], offset: usize, relative: [u8; 16], base: u8) -> [u8; 16] {
    let mut candidate = [0u8; 16];
    for (i, slot) in candidate.iter_mut().enumerate() {
        let value = window[i] ^ relative[(offset + i) & 15] ^ base;
        #[expect(clippy::cast_possible_truncation, reason = "i < 16")]
        let index = i as u8;
        *slot = value.wrapping_sub(index).wrapping_mul(INVERSES[i]) ^ 0x30;
    }
    candidate
}

/// The Arcade credential in the three block snapshots: every table mask, block offset and
/// base byte gives a candidate, and the first that decodes `sinf` is it.
pub(crate) fn credential(
    blocks: &[Vec<u8>; 3],
    sinf: &[u8],
    image: &[u8],
) -> Result<[u8; 16], String> {
    let masks = table_masks(image);
    if masks.is_empty() {
        return Err("no Arcade table masks found in fairplayd".to_owned());
    }
    for block in [&blocks[1], &blocks[0], &blocks[2]] {
        for relative in &masks {
            for offset in 0..block.len().saturating_sub(15) {
                let window = &block[offset..offset + 16];
                if let Some(found) = (0..=255u8)
                    .map(|base| candidate(window, offset, *relative, base))
                    .find(|candidate| derive_work16(candidate, sinf).is_ok())
                {
                    return Ok(found);
                }
            }
        }
    }
    Err("no Arcade credential found in the captured blocks".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inverses_are_inverses() {
        for (i, &inverse) in INVERSES.iter().enumerate() {
            let odd = u8::try_from(2 * i + 1).expect("small");
            assert_eq!(odd.wrapping_mul(inverse), 1);
        }
    }
}
