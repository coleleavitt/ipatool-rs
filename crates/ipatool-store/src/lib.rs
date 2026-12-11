//! Port of the Go `internal/store` packages from <https://github.com/majd/ipatool>: the
//! precomputed Store profile and (in progress) the framework emulator. See `PLAN.md`.
//!
//! Every fallible function returns Go's error text; per-function `# Errors` sections would
//! only repeat it.
#![allow(clippy::missing_errors_doc)]

pub mod emulator;

pub mod backend;
pub(crate) mod cookie;
pub mod gourl;
pub mod http;
pub mod plist_body;
pub mod profile;
pub mod terms;

/// Lowercase hexadecimal, Go's `%x` of a byte slice.
pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|byte| {
            [
                DIGITS[usize::from(byte >> 4)],
                DIGITS[usize::from(byte & 15)],
            ]
        })
        .map(char::from)
        .collect()
}
