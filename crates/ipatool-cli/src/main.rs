//! `ipatool` command line interface.

mod app;
#[cfg(feature = "decrypt")]
mod bootstrap;
mod commerce;
#[cfg(feature = "decrypt")]
mod decrypt;
#[cfg(feature = "decrypt")]
mod device;
mod login;
mod mcp;
mod output;
mod progress;
mod prompt;
mod state;
mod versions;

use std::io::IsTerminal as _;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Args, Parser, Subcommand};
use ipatool_appstore::storeauth::EmulatorStoreAmd;
use ipatool_appstore::{Account, Client, CookieJar, CountryCode, LookupQuery, keys};
use ipatool_keychain::{Config, Keychain};
use serde_json::json;

use crate::output::{Format, Output};

#[derive(Parser)]
#[command(
    name = "ipatool",
    version,
    about = "Search, download and decrypt App Store apps"
)]
struct Cli {
    /// Output format.
    #[arg(long, global = true, help_heading = "Global options", value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Verbose logs.
    #[arg(short, long, global = true, help_heading = "Global options")]
    verbose: bool,
    /// Never prompt (also the case when stdin is not a terminal).
    #[arg(long, global = true, help_heading = "Global options")]
    non_interactive: bool,
    /// Passphrase for unlocking the file keychain.
    #[arg(long, global = true, help_heading = "Global options")]
    keychain_passphrase: Option<String>,
    /// Keep this login apart from the default one: keychain entries `<key>/<ID>` and the
    /// cookie file `cookies-<ID>` (letters, digits, '.', '_', '@', '+', '-'; an email
    /// address works).
    #[arg(long, global = true, help_heading = "Global options")]
    keychain_id: Option<String>,
    /// Download progress: auto, bar, json, plain or none (also `IPATOOL_PROGRESS`). Default: a
    /// bar when interactive, else none.
    #[arg(long, global = true, help_heading = "Global options")]
    progress: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Authenticate with the App Store.
    #[command(subcommand)]
    Auth(AuthCommand),
    /// Search for apps available on the App Store.
    Search {
        /// The search term.
        term: String,
        /// Maximum number of results.
        #[arg(short, long, default_value_t = 5)]
        limit: i64,
        #[command(flatten)]
        store: StoreArgs,
    },
    /// List the newest versions (up to 25) with display names from the public
    /// catalog. Needs no login.
    CatalogVersions {
        #[command(flatten)]
        app: app::AppArgs,
        #[command(flatten)]
        store: StoreArgs,
    },
    /// Obtain a license for the app from the App Store.
    Purchase(commerce::PurchaseArgs),
    /// Download iOS, iPadOS, tvOS, watchOS, visionOS, and macOS app packages from the App
    /// Store.
    Download(commerce::DownloadArgs),
    /// List apps owned by the authenticated App Store account.
    ListPurchases(commerce::ListPurchasesArgs),
    /// List the available versions of an App Store app.
    ListVersions(versions::ListVersionsArgs),
    /// Retrieves the metadata for a specific version of an app.
    GetVersionMetadata(versions::GetVersionMetadataArgs),
    /// Serve App Store tools over MCP using stdio
    #[command(
        long_about = "Serve App Store tools over the Model Context Protocol using stdio.\nAuthenticate with 'ipatool auth login' before using the tools.\nRuns non-interactively; authentication tools are not exposed."
    )]
    Mcp,
    /// Download (or read local .ipa files) and decrypt one or more apps offline with the
    /// account's 16-byte credential.
    #[cfg(feature = "decrypt")]
    Decrypt(decrypt::DecryptArgs),
    /// Mint the account's decryption credential on a jailbroken device over SSH (one
    /// time) and check the device for on-device decryption.
    #[cfg(feature = "decrypt")]
    #[command(
        long_about = "Mint the account's 16-byte FairPlay credential on a jailbroken device over SSH and save it\nas credential.bin (and credential.arcade.bin when an Apple Arcade app is installed) in the\nstate directory, where `ipatool decrypt` reads it. The device must have OpenSSH, be signed in\nto the account, and have an App Store app of the account installed. The device options are\nsaved as device.json for later runs and for decrypt's on-device fallback, which also needs\nAppSync Unified and appinst. Secrets are never saved: the SSH password (also used for sudo)\ncomes from IPATOOL_DEVICE_PASSWORD, a key passphrase from IPATOOL_DEVICE_KEY_PASSPHRASE,\na separate sudo password from IPATOOL_DEVICE_SUDO_PASSWORD, or a prompt; ssh-agent keys,\n~/.ssh/config Host entries and ~/.ssh/id_* keys are used too."
    )]
    DecryptBootstrap(bootstrap::BootstrapArgs),
}

#[derive(Subcommand)]
enum AuthCommand {
    /// Login to the App Store.
    Login(login::LoginArgs),
    /// Show current account info.
    Info,
    /// Revoke your App Store credentials.
    Revoke,
}

#[derive(Args)]
struct StoreArgs {
    /// Platform: iphone, ipad, appletv, watchos, visionos, or macos.
    #[arg(long)]
    platform: Option<String>,
    /// Storefront country code. Defaults to the logged-in account's storefront.
    #[arg(long)]
    country: Option<CountryCode>,
}

type BoxError = Box<dyn std::error::Error>;

const KEYCHAIN_SERVICE_NAME: &str = "ipatool-auth.service";

const COOKIE_JAR_FILE_NAME: &str = "cookies";

pub(crate) fn state_dir() -> Result<PathBuf, BoxError> {
    // Go's `machine.HomeDirectory`: `%HOMEDRIVE%` joined with `%HOMEPATH%` on Windows.
    #[cfg(windows)]
    let home = {
        let var = |name| std::env::var_os(name).unwrap_or_default();
        PathBuf::from(var("HOMEDRIVE")).join(var("HOMEPATH"))
    };
    #[cfg(not(windows))]
    let home = std::env::home_dir().ok_or("could not find the home directory")?;
    Ok(state::prepare(&home, |name| std::env::var(name).ok())?)
}

/// `--keychain-id`: `None` for the default entries. The ID becomes part of keychain
/// keys and of a file name, so it is limited to characters that are safe in both.
fn keychain_id(cli: &Cli) -> Result<Option<&str>, BoxError> {
    let Some(id) = cli.keychain_id.as_deref().filter(|id| !id.is_empty()) else {
        return Ok(None);
    };
    let valid = !id.starts_with('.')
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '@' | '+' | '-'));
    if !valid {
        return Err(format!(
            "invalid keychain ID {id:?}: use letters, digits, '.', '_', '@', '+' or '-', not starting with '.'"
        )
        .into());
    }
    Ok(Some(id))
}

/// A client sharing the Go tool's cookie jar (`cmd/common.go` `newCookieJar`); a
/// `--keychain-id` login keeps its own jar, so sessions of two accounts never mix.
fn store_client(cli: &Cli) -> Result<Client, BoxError> {
    let name = match keychain_id(cli)? {
        None => COOKIE_JAR_FILE_NAME.to_owned(),
        Some(id) => format!("{COOKIE_JAR_FILE_NAME}-{id}"),
    };
    let jar = CookieJar::open(state_dir()?.join(name))?;
    Ok(Client::with_cookie_jar(Arc::new(jar))?)
}

/// `--country`, or the country of the logged-in account's storefront as Go uses.
async fn country(cli: &Cli, client: &Client, store: &StoreArgs) -> Result<CountryCode, BoxError> {
    if let Some(country) = &store.country {
        return Ok(country.clone());
    }
    let account = account_info(&open_keychain(cli).await?).await?;
    let code = client
        .country_code_from_store_front(&account.store_front)
        .await
        .map_err(|err| format!("country code is invalid: {err}"))?;
    Ok(code.parse()?)
}

/// Prompts are possible: no `--non-interactive`, not under `mcp`, and stdin is a terminal.
fn interactive(cli: &Cli) -> bool {
    !cli.non_interactive && !matches!(cli.command, Command::Mcp) && std::io::stdin().is_terminal()
}

/// The Go keychain setup (`cmd/common.go` `newKeychain`).
async fn open_keychain(cli: &Cli) -> Result<Keychain, BoxError> {
    let id = keychain_id(cli)?.map(str::to_owned);
    let state_dir = state_dir()?;
    let passphrase = cli.keychain_passphrase.clone().unwrap_or_default();
    let interactive = interactive(cli);
    Ok(Keychain::open(Config {
        service_name: KEYCHAIN_SERVICE_NAME.to_owned(),
        id,
        file_dir: state_dir,
        passphrase: Box::new(move |dir| {
            if !passphrase.is_empty() {
                return Ok(passphrase.clone());
            }
            if !interactive {
                return Err("keychain passphrase is required when not running in interactive mode; use the \"--keychain-passphrase\" flag".to_owned());
            }
            prompt::read_prompt(
                &format!(
                    "enter passphrase to unlock {} (this is separate from your Apple ID password): ",
                    dir.display()
                ),
                true,
            )
            .map_err(|err| format!("failed to read password: {err}"))
        }),
    })
    .await)
}

async fn account_info(keychain: &Keychain) -> Result<Account, BoxError> {
    let data = keychain
        .get(keys::ACCOUNT)
        .await
        .map_err(|err| format!("failed to get account: {err}"))?;
    Ok(serde_json::from_slice(&data).map_err(|err| format!("failed to unmarshal json: {err}"))?)
}

/// Go's `Revoke`: removes the account and the kbsync cache, reporting both errors.
async fn revoke(keychain: &Keychain) -> Result<(), BoxError> {
    let mut errors = Vec::new();
    if let Err(err) = keychain.remove(keys::ACCOUNT).await {
        errors.push(format!("failed to remove account from keychain: {err}"));
    }
    if let Err(err) = keychain.remove(keys::KBSYNC).await
        && !err.is_not_found()
    {
        errors.push(format!(
            "failed to remove kbsync cache from keychain: {err}"
        ));
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("\n").into())
    }
}

async fn run_auth(cli: &Cli, command: &AuthCommand, out: &Output) -> Result<(), BoxError> {
    let keychain = open_keychain(cli).await?;
    match command {
        AuthCommand::Login(args) => {
            let client = store_client(cli)?;
            login::run(
                args.clone(),
                interactive(cli),
                out,
                prompt::read_prompt,
                async |input| {
                    client
                        .native_login(&input, &keychain, &EmulatorStoreAmd)
                        .await
                },
            )
            .await?;
        }
        AuthCommand::Info => {
            let account = account_info(&keychain).await?;
            out.info(json!({ "name": account.name, "email": account.email, "success": true }));
        }
        AuthCommand::Revoke => {
            revoke(&keychain).await?;
            out.info(json!({ "success": true }));
        }
    }
    Ok(())
}

async fn run(cli: &Cli, out: &Output) -> Result<(), BoxError> {
    match &cli.command {
        Command::Auth(command) => run_auth(cli, command, out).await?,
        Command::Search { term, limit, store } => {
            let client = store_client(cli)?;
            let country = country(cli, &client, store).await?;
            let platform = commerce::parse_platform_filter(store.platform.as_deref())?;
            let apps = client.search(term, &country, *limit, platform).await?;
            out.info(json!({ "count": apps.len(), "apps": apps }));
        }
        Command::CatalogVersions { app, store } => {
            let client = store_client(cli)?;
            let country = country(cli, &client, store).await?;
            let platform = commerce::parse_platform_filter(store.platform.as_deref())?;
            let app = app.resolve()?;
            let query = if app.bundle_id.is_empty() {
                LookupQuery::AppId(app.app_id)
            } else {
                LookupQuery::BundleId(app.bundle_id)
            };
            let app = client.lookup(&query, &country, platform).await?;
            let versions = client
                .catalog_version_history(app.id, &country, platform)
                .await?;
            out.info(json!({ "app": app, "count": versions.len(), "versions": versions }));
        }
        Command::Purchase(args) => {
            let (client, keychain) = (store_client(cli)?, open_keychain(cli).await?);
            let session = client.store_session(&keychain, &EmulatorStoreAmd);
            commerce::purchase(args, &session, out).await?;
        }
        Command::Download(args) => {
            let (client, keychain) = (store_client(cli)?, open_keychain(cli).await?);
            let session = client.store_session(&keychain, &EmulatorStoreAmd);
            commerce::download(
                args,
                &session,
                interactive(cli),
                cli.progress.as_deref(),
                out,
            )
            .await?;
        }
        Command::ListPurchases(args) => {
            let (client, keychain) = (store_client(cli)?, open_keychain(cli).await?);
            let session = client.store_session(&keychain, &EmulatorStoreAmd);
            commerce::list_purchases(args, &session, out).await?;
        }
        Command::ListVersions(args) => {
            let (client, keychain) = (store_client(cli)?, open_keychain(cli).await?);
            let session = client.store_session(&keychain, &EmulatorStoreAmd);
            let cache = state_dir()?.join(versions::VERSION_METADATA_CACHE_FILE_NAME);
            versions::list_versions(args, &session, Some(&cache), out).await?;
        }
        Command::GetVersionMetadata(args) => {
            let (client, keychain) = (store_client(cli)?, open_keychain(cli).await?);
            let session = client.store_session(&keychain, &EmulatorStoreAmd);
            versions::get_version_metadata(args, &session, out).await?;
        }
        Command::Mcp => {
            let (client, keychain) = (store_client(cli)?, open_keychain(cli).await?);
            let session = client.store_session(&keychain, &EmulatorStoreAmd);
            Box::pin(mcp::serve(&session, rmcp::transport::stdio_pipes())).await?;
        }
        #[cfg(feature = "decrypt")]
        Command::Decrypt(args) => {
            let (client, keychain) = (store_client(cli)?, open_keychain(cli).await?);
            let session = client.store_session(&keychain, &EmulatorStoreAmd);
            decrypt::run(
                args,
                &session,
                interactive(cli),
                cli.progress.as_deref(),
                out,
            )
            .await?;
        }
        #[cfg(feature = "decrypt")]
        Command::DecryptBootstrap(args) => {
            // The account picks which installed app triggers FairPlay; without one any
            // installed App Store app is used.
            let dsid = match account_info(&open_keychain(cli).await?).await {
                Ok(account) => account.directory_services_id.parse().ok(),
                Err(_) => None,
            };
            bootstrap::run(args, dsid, &state_dir()?, interactive(cli), out).await?;
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let out = if matches!(cli.command, Command::Mcp) {
        Output::mcp(cli.verbose)
    } else {
        Output::new(cli.format, cli.verbose)
    };
    match run(&cli, &out).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            out.error(error.as_ref());
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cli(args: &[&str]) -> Cli {
        Cli::try_parse_from(std::iter::once("ipatool").chain(args.iter().copied())).unwrap()
    }

    #[test]
    fn keychain_id_is_a_global_flag_that_defaults_to_the_shared_entries() {
        assert_eq!(keychain_id(&cli(&["auth", "info"])).unwrap(), None);
        for args in [
            &["--keychain-id", "work@example.com", "auth", "info"][..],
            &["auth", "info", "--keychain-id", "work@example.com"],
            &["download", "-i", "1", "--keychain-id=work@example.com"],
        ] {
            assert_eq!(
                keychain_id(&cli(args)).unwrap(),
                Some("work@example.com"),
                "{args:?}"
            );
        }
    }

    #[test]
    fn rejects_keychain_ids_unsafe_in_keys_or_file_names() {
        for id in ["a/b", "..", ".hidden", "a b", "a\\b", "é"] {
            let error = keychain_id(&cli(&["--keychain-id", id, "auth", "info"])).unwrap_err();
            assert!(
                error
                    .to_string()
                    .starts_with(&format!("invalid keychain ID {id:?}")),
                "{error}"
            );
        }
        assert!(keychain_id(&cli(&["--keychain-id", "A.b_c+d-1@x", "auth", "info"])).is_ok());
    }
}
