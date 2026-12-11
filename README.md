# ipatool (Rust)

Search the App Store, sign in, get free apps, download app packages and decrypt them from the
command line. It started as a Rust port of [ipatool](https://github.com/majd/ipatool) and
keeps its login state, but the command line is its own.

## Commands

| Command | What it does |
|---|---|
| `auth login` / `auth info` / `auth revoke` | Sign in (with 2FA), show, or remove the saved account |
| `search` | Search the App Store |
| `purchase` | Get a license for a free app |
| `download` | Download an IPA (iOS, iPadOS, tvOS, watchOS, visionOS) or a macOS `.pkg`; a missing free license is obtained on the way |
| `decrypt` | Download (or read local `.ipa` files) and decrypt one or more apps offline with the account's 16-byte credential |
| `decrypt-bootstrap` | Mint that credential on a jailbroken device over SSH (one time) |
| `list-versions` | List an app's version IDs; `--with-metadata` adds display versions and dates |
| `get-version-metadata` | Display version and release date of one version ID |
| `list-purchases` | Apps the account owns |
| `catalog-versions` | Newest 25 versions with display names, from the public catalog (no login) |
| `mcp` | The store tools as an MCP server over stdio |

An app is named the same way everywhere: a bundle identifier, a numeric App Store ID or an App
Store URL, as the first argument (`-b <bundle-id>` and `-i <id>` also work). Global flags
(`--format`, `--verbose`, `--non-interactive`, `--progress`, `--keychain-id`) go before or
after the subcommand.

```console
$ ipatool auth login -e you@example.com
$ ipatool download ai.perplexity.app -o ~/Downloads
$ ipatool decrypt com.burbn.instagram com.atebits.Tweetie2 -o ~/decrypted
$ ipatool decrypt ~/Downloads/App_1.0.ipa
$ ipatool list-versions ai.perplexity.app --with-metadata --format json
```

`list-versions --with-metadata` takes the newest 25 versions from the public catalog in one
request, fetches older ones from the store (`--concurrency`, default 4), and caches them in
`version-metadata.json` in the state directory.

Prompts (password, 2FA, keychain passphrase) only happen when stdin is a terminal; with
`--non-interactive` or from a script, pass the values as flags.

### Download progress

`--progress` or the `IPATOOL_PROGRESS` environment variable (the flag wins) picks the output.
Without either: a bar in an interactive terminal, nothing otherwise.

| Mode | Output |
|---|---|
| `auto` | `none` with `--format json`, `bar` in an interactive terminal, otherwise `plain` |
| `bar` | Progress bar on stdout |
| `json` | JSON lines on stderr at most four times per second, such as `{"level":"info","event":"progress","phase":"downloading","bytes":1048576,"total":52428800,"time":"..."}` |
| `plain` | One line per phase on stderr (`resolving`, `purchasing`, `downloading`, `decrypting`, `patching`), plus the downloaded size every 1% (fewer for downloads shorter than 3 seconds) and at least every 15 seconds |
| `none` | No progress output |

Packages of 128 MiB or more download over four parallel ranges; only the first is written to
`<name>.tmp`, the others are staged and appended at the end.

### Several accounts

The global `--keychain-id <ID>` keeps a login apart from the default one: its keychain entries
are named `<key>/<ID>` (for example `account/<ID>`) and its cookies go to `cookies-<ID>` in the
state directory. An email address works as the ID.

```console
$ ipatool --keychain-id work@example.com auth login -e work@example.com
$ ipatool --keychain-id work@example.com download com.example.app
$ ipatool auth info                      # the default login
```

The first login under a new ID also sets up its own anisette state, as a first login does.

## State and sign-in

The Rust tool uses the same state directory (`$XDG_STATE_HOME/ipatool`, `$XDG_DATA_HOME/ipatool`
or `~/.ipatool`), the same keyring entries (service `ipatool-auth.service`) and the same cookie
jar, so a login made with Go ipatool keeps working. On Linux the Secret Service collection is found by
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
cargo build --release --no-default-features   # MIT build without decrypt
```

Platforms: Linux (x86_64, arm64), macOS (arm64, x86_64), Windows x86_64. Linux is tested end to
end; macOS and Windows build and pass the unit tests in CI but have not been run against the
App Store. `scripts/build-ios.sh` builds a signed binary for jailbroken iOS 15+ (patched
Unicorn, `ldid`); it has not been run on a device. Windows arm64 is not supported, because
Unicorn's C build does not support it.

## Decryption (GPL-3)

`ipatool decrypt` produces decrypted IPAs like `ipadecrypt`. It takes one or more apps: bundle
IDs, numeric App Store IDs, App Store URLs or local `.ipa` files. Apps that are not local files
are downloaded first (a missing free license is obtained), then decrypted offline with the
account's 16-byte credential. With several apps, `-o` is a directory (created when missing) and
one failing app does not stop the others.

```sh
ipatool decrypt <app>... [-o OUT] [--credential credential.bin] [--external-version-id ID]
```

- The credential defaults to `credential.bin` in the ipatool state directory, then
  `./credential.bin`. Apple Arcade apps also need the account's Arcade credential,
  `credential.arcade.bin` next to it.
- The output is `<name>.decrypted.ipa` next to a local input, else in the current directory.
- App extensions are decrypted too. The output leaves out `SC_Info`, `iTunesMetadata.plist`,
  dSYMs, symbol maps and the Watch app.
- Fat binaries are thinned to one slice (arm64, else arm64e, else arm64_32, else 32-bit ARM,
  armv7 when there are several). Page keys come from `.v5.supf`, `.v4.supp`, `.supf` or
  `.supp`, newest first.
- Every Mach-O in the output is checked before it is written: one left with `cryptid` != 0 or a
  zero-filled encrypted region fails the app and lists the binaries.

The credential is minted once per account on a jailbroken device:

```sh
# Device options are saved as device.json in the state directory; the SSH password (also the
# sudo password) comes from IPATOOL_DEVICE_PASSWORD or a prompt, never from a file. Keys,
# ssh-agent and ~/.ssh/config Host entries are picked up like OpenSSH does.
ipatool decrypt-bootstrap --device-host <host|alias> [--device-port N] [--device-user root] \
    [--device-key ~/.ssh/id_ed25519] [--device-usb [--device-udid UDID]] [--remint]
```

`decrypt --on-device` decrypts on that device instead of offline (no credential needed): it
installs the IPA with AppSync Unified + `appinst` (adding the device's family when the app does
not support it), dumps the decrypted pages with ipadecrypt's helper, builds the output from the
unpatched source IPA, verifies it, and uninstalls the app again when this run installed it.
`decrypt` never falls back to the device by itself.

- `decrypt-bootstrap` mints the account's 16-byte credential (and its Apple Arcade credential
  when an Arcade app of the account is installed) with fairplay-decrypt's device programs,
  built from source by `scripts/build-credential-tools.sh` and embedded in the crate; see
  `crates/ipatool-decrypt/device/README.md`.

The decryption lives in the crate `ipatool-decrypt`, a Rust port of ipadecrypt's
`internal/fairplay`, `internal/credmint`, `internal/device` and `internal/pipeline`
([londek/ipadecrypt](https://github.com/londek/ipadecrypt), MIT), which itself ports
[EthanArbuckle/fairplay-decrypt](https://github.com/EthanArbuckle/fairplay-decrypt) (GPL-3; its
`credential-retrieval` programs are the mint's device side). That crate is licensed
**GPL-3.0-or-later** and the `decrypt` feature that links it is on by default, so the default
binary is GPL-3. `cargo build --no-default-features` builds an MIT binary without `decrypt` and
`decrypt-bootstrap`.

## License

The source is MIT, like the original, except the `ipatool-decrypt` crate
(`crates/ipatool-decrypt`), which is GPL-3.0-or-later; see its `LICENSE`. The default build
links it (the `decrypt` feature) and is therefore GPL-3; `--no-default-features` builds an MIT
binary. See [LICENSE](LICENSE).
