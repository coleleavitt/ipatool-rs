# ipatool (Rust)

A Rust port of [ipatool](https://github.com/majd/ipatool): search the App Store, sign in,
purchase free apps, and download app packages from the command line.

**Status:** every command of Go ipatool is ported (tracked against upstream commit
`3b02b4c`). The JSON output (`--format json`) matches the Go tool; text output uses this
port's own format. See [`PLAN.md`](PLAN.md) for the per-phase notes and known differences.

## Commands

| Command | What it does |
|---|---|
| `auth login` / `auth info` / `auth revoke` | Sign in (with 2FA), show, or remove the saved account |
| `search` | Search the App Store |
| `purchase` | Get a license for a free app |
| `download` | Download an IPA (iOS, iPadOS, tvOS, watchOS, visionOS) or a macOS `.pkg` |
| `list-versions` | List an app's version IDs; `--with-metadata` adds display versions and dates |
| `get-version-metadata` | Display version and release date of one version ID |
| `list-purchases` | Apps the account owns |
| `catalog-versions` | Newest 25 versions with display names, from the public catalog (no login) |
| `mcp` | The same tools as an MCP server over stdio |
| `decrypt` | Download (or read a local `.ipa`) and decrypt it offline with a 16-byte credential (opt-in `decrypt` feature; GPL-3) |

```console
$ ipatool auth login -e you@example.com
$ ipatool download -b ai.perplexity.app --purchase -o ~/Downloads
$ ipatool list-versions -b ai.perplexity.app --with-metadata --format json
```

`list-versions --with-metadata` takes the newest 25 versions from the public catalog in one
request, fetches older ones from the store (`--concurrency`, default 4), and caches them in
`version-metadata.json` in the state directory.

### Download progress

`download` reports progress according to `--progress` or the `IPATOOL_PROGRESS` environment
variable (the flag wins), as proposed upstream in majd/ipatool#649. Without either, it behaves
like Go ipatool: a progress bar on stdout in interactive sessions, nothing with
`--non-interactive`.

| Mode | Output |
|---|---|
| `auto` | `none` with `--format json`, `bar` in an interactive terminal, otherwise `plain` |
| `bar` | Progress bar on stdout |
| `json` | JSON lines on stderr at most four times per second, such as `{"level":"info","event":"progress","phase":"downloading","bytes":1048576,"total":52428800,"time":"..."}` |
| `plain` | One line per phase on stderr (`resolving`, `purchasing`, `downloading`, `decrypting`, `patching`), plus the downloaded size every 1% (fewer for downloads shorter than 3 seconds) and at least every 15 seconds |
| `none` | No progress output |

Coding agents and other tools that capture output should use `--non-interactive --progress
plain`: short output without control characters. Text log lines never contain colors.

Packages of 128 MiB or more download over four parallel ranges; only the first is written to
`<name>.tmp`, the others are staged and appended at the end. `--no-parallel` keeps the whole
download on one connection, so a tool that watches the `.tmp` file sees it grow steadily
(majd/ipatool#669).

### Several accounts

The global `--keychain-id <ID>` keeps a login apart from the default one
(majd/ipatool#235): its keychain entries are named `<key>/<ID>` (for example `account/<ID>`)
and its cookies go to `cookies-<ID>` in the state directory. Without the flag the tool uses
the Go tool's entries, unchanged. An email address works as the ID.

```console
$ ipatool --keychain-id work@example.com auth login -e work@example.com
$ ipatool --keychain-id work@example.com download -b com.example.app
$ ipatool auth info                      # the default login, shared with Go ipatool
```

The first login under a new ID also sets up its own anisette state, as a first login does.

## Compatibility with Go ipatool

The Rust tool uses the same state directory (`$XDG_STATE_HOME/ipatool`, `$XDG_DATA_HOME/ipatool`
or `~/.ipatool`), the same keyring entries (service `ipatool-auth.service`) and the same cookie
jar, so one login works for both tools. On Linux the Secret Service collection is found by
its D-Bus path as Go does, else by its label, which also finds it on oo7-daemon (Fedora 45,
majd/ipatool#679). Sign-in uses the same Store emulator as Go (Apple's
binaries run under Unicorn); the Apple framework files it needs are downloaded once from
Apple's restore image and checked against pinned SHA-256 digests.

## Build

Needs a nightly Rust toolchain, CMake and a C compiler (Unicorn is built from source).

```sh
cargo build --release
cargo test --workspace
env -u CLIPPY_CONF_DIR cargo clippy --workspace --all-targets -- -D warnings
scripts/parity.sh                       # compare with a Go ipatool binary (offline)
IPATOOL_PARITY_LIVE=1 scripts/parity.sh  # also run read-only live checks
```

Platforms: Linux (x86_64, arm64), macOS (arm64, x86_64), Windows x86_64. Linux is tested end to
end; macOS and Windows build and pass the unit tests in CI but have not been run against the
App Store. `scripts/build-ios.sh` builds a signed binary for jailbroken iOS 15+ (patched
Unicorn, `ldid`); it has not been run on a device. Windows arm64 is not supported, because
Unicorn's C build does not support it.

## Offline FairPlay decryption (opt-in, GPL-3)

The non-default `decrypt` feature adds an `ipatool decrypt` command that produces a decrypted
IPA like `ipadecrypt`. The app is named by a positional argument (a bundle ID, a numeric App
Store ID, an App Store URL, or a path to a local `.ipa`) or by `-b`/`--bundle-identifier` and
`-i`/`--app-id`; a value given both ways must agree. Unless the input is a local file, the app
is downloaded with the normal `download` path (same flags and retry/re-login logic). Then it
is decrypted offline with the account's 16-byte credential.

```sh
cargo build --release --features ipatool-cli/decrypt
ipatool decrypt <bundle-id | app-id | url | path/to/app.ipa> [-b ID] [-i N] [-o OUT] \
    [--credential credential.bin] [--arcade-credential credential.arcade.bin] \
    [--skip-appex] [--keep-watch] [--purchase] [--external-version-id ID]
```

- The credential defaults to `credential.bin` in the ipatool state directory, then
  `./credential.bin`. Apple Arcade apps need the account's second (Arcade) credential:
  `--arcade-credential`, else `credential.arcade.bin` next to the credential when it exists.
- Fat binaries are thinned to one slice (arm64, else arm64e, else arm64_32, else 32-bit ARM,
  armv7 when there are several). Page keys come from `.v5.supf`, `.v4.supp`, `.supf` or
  `.supp`, newest first.
- The output leaves out `SC_Info`, `iTunesMetadata.plist`, dSYMs and symbol maps, and the Watch
  app unless `--keep-watch`. `--skip-appex` leaves app extensions encrypted.
- Every Mach-O in the output is checked before it is written: one left with `cryptid` != 0 or
  a zero-filled encrypted region fails the command and lists the binaries.

When the offline decryptor cannot decrypt an app, `ipatool decrypt` falls back to decrypting
it on a jailbroken device (the device side of ipadecrypt, ported in the same `ipatool-decrypt`
crate; see `PLAN.md`'s "Device-side decryption" section). Nothing ran on a real device during
the port: the SSH layer, the mint and the fallback are verified against a fake device in
`crates/ipatool-decrypt/tests` (a real local OpenSSH server with fake device tools).

```sh
# One time per account, on the jailbroken device: mint the credentials and check the device.
# Device options are saved as device.json in the state directory; the SSH password (also the
# sudo password) comes from IPATOOL_DEVICE_PASSWORD or a prompt, never from a file. Keys,
# ssh-agent and ~/.ssh/config Host entries are picked up like OpenSSH does.
ipatool decrypt-bootstrap --device-host <host|alias> [--device-port N] [--device-user root] \
    [--device-key ~/.ssh/id_ed25519] [--device-usb[=true] [--device-udid UDID]] [--remint]

# Per app; also automatic when offline decryption fails and a device is configured.
ipatool decrypt <app.ipa> --on-device          # or --no-on-device to forbid the fallback
    [--force-uninstall | --no-uninstall] [--patch-device-type] [--skip-appex]
    [--no-verify | --extra-verify]
```

- `decrypt-bootstrap` mints the account's 16-byte credential (and its Apple Arcade credential
  when an Arcade app of the account is installed) with fairplay-decrypt's device programs,
  built from source by `scripts/build-credential-tools.sh` and embedded in the crate; see
  `crates/ipatool-decrypt/device/README.md`.
- The fallback installs the (patched) IPA with AppSync Unified + `appinst`, runs ipadecrypt's
  helper to dump the decrypted pages, assembles the output from the *unpatched* source IPA
  (so a lowered `MinimumOSVersion` or stripped Watch app never reach it, ipadecrypt #19),
  verifies it and uninstalls the app again unless told otherwise.

The decryption lives in the separate crate `ipatool-decrypt`, a Rust port of ipadecrypt's
`internal/fairplay`, `internal/credmint`, `internal/device` and `internal/pipeline`
([londek/ipadecrypt](https://github.com/londek/ipadecrypt), MIT), which
itself ports [EthanArbuckle/fairplay-decrypt](https://github.com/EthanArbuckle/fairplay-decrypt)
(GPL-3; its `credential-retrieval` programs are the mint's device side). That crate is
licensed **GPL-3.0-or-later**, so a binary built with the `decrypt`
feature is GPL-3. The default build does not enable the feature and does not link the GPL
crate, so it stays MIT. The release workflow builds without the feature.

## License

MIT, like the original, except the optional `ipatool-decrypt` crate
(`crates/ipatool-decrypt`), which is GPL-3.0-or-later; see its `LICENSE`. Binaries built with
the `decrypt` feature link it and are therefore GPL-3. See [LICENSE](LICENSE).
