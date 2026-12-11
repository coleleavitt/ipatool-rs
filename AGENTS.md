# ipatool (Rust): agent guide

Read `PLAN.md` first: it has the crate layout and the history of the port.
`CLAUDE.md` holds the same rules for Claude Code.

## What this is

A Rust App Store tool that started as a port of the Go `ipatool` (`~/GolandProjects/ipatool`,
remote `upstream` = `majd/ipatool`). Since 2026-12-11 it is its own tool: the command line and
text output no longer follow Go's, and there is no parity check against the Go binary.

- Keep wire formats exact: URLs, query order, headers, plist/JSON keys, user agents, failure
  codes. The Go source is still the reference for what Apple expects.
- Keep the on-disk state (account JSON, keyring entries, cookie jar, caches) readable, so an
  existing login keeps working.
- Do not guess Apple behavior. If neither the Go code nor a capture shows it, leave it out and
  note it in `PLAN.md`.

## Code rules

- Edition 2024, built with the machine's default nightly toolchain (the global cargo config
  passes nightly `-Z` flags, so do not pin a stable toolchain).
- Clippy `all` + `pedantic` are deny-level. No `unwrap`/`expect`/panics in library code
  except on values that are infallible by construction (constant URLs), with a message.
- `unsafe` is denied workspace-wide. The SAP crate may allow it in one module for the
  emulator boundary, `ipatool-appstore/src/sys.rs` for the OS calls Go makes through
  `x/sys` and `purego` (adapters, IOKit, process check), and the CLI's Windows console
  module in `prompt.rs`; every block has a `// SAFETY:` comment.
- Typed errors (`thiserror`) in libraries; the CLI turns them into output lines.
- Async with `tokio` + `reqwest` (rustls).
- Comments explain why, not what.

## Validation

```sh
cargo fmt --all --check
env -u CLIPPY_CONF_DIR cargo clippy --workspace --all-targets -- -D warnings   # repo clippy.toml, as in CI
cargo test --workspace
cargo test -p ipatool-cli --no-default-features   # the MIT build without decrypt
```

Default tests are offline and use fixtures. Live tests are `#[ignore]` and run only when
asked (`cargo test -- --ignored`).

Optional cross-checks, skipped unless their variable is set:

```sh
# Go keyring file format, both directions
(cd crates/ipatool-keychain/tests/go_helper && GOTOOLCHAIN=auto go build -o /tmp/kr .)
IPATOOL_GO_KEYRING=/tmp/kr cargo test -p ipatool-keychain --test go_interop
# live Secret Service, throwaway collection `ipatool-rust-test.service`
IPATOOL_TEST_SECRET_SERVICE=1 cargo test -p ipatool-keychain --test go_interop
# a copy of a real Go cookie jar (the original is not written)
IPATOOL_GO_COOKIES=~/.ipatool/cookies cargo test -p ipatool-appstore cookies
# regenerate the Store profile and compare it with the committed one (decoded bytes);
# without --cache it reads the pinned restore image from Apple's CDN
cargo run --release -p ipatool-profilegen -- --check --cache <copy of dyld_shared_cache_arm64e>
# the macOS restore-image extraction against Apple's CDN (about 250 MB of range reads)
IPATOOL_TEST_SAP_REMOTE=1 cargo test -p ipatool-sap --release extracts_the_pinned_frameworks
```

## Apple services and accounts

- Live requests go to real Apple services with the user's own account. Keep them few:
  Apple rate-limits (HTTP 429) and per-version metadata calls are slow.
- Never write passwords, 2FA codes, tokens, cookies, keyring contents or anisette state
  into logs, fixtures, commits or chat. Fixtures must be sanitized.
- Never run `auth login`, `purchase` or anything that changes account state unless the
  user asked for that run.
- Downloaded `.ipa`/`.pkg` files and HAR captures stay untracked (`.gitignore`).
