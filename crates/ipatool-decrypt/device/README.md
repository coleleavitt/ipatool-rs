# Device programs

Signed arm64 iOS programs that `ipatool decrypt-bootstrap` and the on-device fallback
of `ipatool decrypt` upload to a jailbroken device over SSH. The crate embeds them with
`include_bytes!`; `SHA256SUMS` lists the committed files and a unit test checks the
embedded bytes against it, plus each program's Mach-O platform and entitlements.

| File | Source | License |
| --- | --- | --- |
| `credential.ios`, `driver.ios`, `trigger.ios`, `arcade-capture.ios` | EthanArbuckle/fairplay-decrypt `credential-retrieval/` at `d81d98b`, with `patches/` | GPL-3.0-or-later |
| `static-key-table.bin`, `core4-word-table.bin` | the same tree, copied | GPL-3.0-or-later |
| `ipadecrypt-helper-arm64` | londek/ipadecrypt `helper/*.c` at `7c82f86` | MIT |
| `patches/*.patch` | londek/ipadecrypt `internal/credmint/toolchain/` at `7c82f86` | MIT |

Rebuild with `scripts/build-credential-tools.sh` (clang with `ld64.lld`, an iPhoneOS SDK,
`ldid`); `--check` rebuilds into a temporary directory and compares. With the same
toolchain the output is byte-identical. It is not byte-identical to ipadecrypt's
prebuilt copies (different clang, SDK and signer). The entitlements, the deployment
targets and the data tables match, and so do the imported symbols except that clang 22
folds the one `strcmp` call of `driver.c` away.
