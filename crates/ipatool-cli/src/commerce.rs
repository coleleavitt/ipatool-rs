//! `purchase`, `download` and `list-purchases` (Go `cmd/purchase.go`, `cmd/download.go`,
//! `cmd/purchases.go`).

use std::io::IsTerminal as _;
use std::path::PathBuf;
use std::time::Instant;

use clap::Args;
use ipatool_appstore::storeauth::EmulatorStoreAmd;
use ipatool_appstore::{
    Account, App, CatalogVersion, CountryCode, DEFAULT_OWNED_APPS_LIMIT, DownloadInput,
    DownloadOutput, ListVersionsOutput, LoginInput, LookupQuery, MAX_OWNED_APPS_LIMIT,
    OwnedAppsInput, OwnedAppsOutput, Phase, Platform, ProgressHandle, Sinf, StoreSession,
    VersionMetadata,
};
use serde_json::json;

use crate::app::{AppArgs, AppRef};
use crate::output::Output;
use crate::{BoxError, progress};

#[derive(Args, Clone)]
pub struct PurchaseArgs {
    #[command(flatten)]
    pub(crate) app: AppArgs,
    /// Platform to purchase for: iphone (iOS), ipad (iPadOS), appletv (tvOS), watchos,
    /// visionos, or macos.
    #[arg(long)]
    pub(crate) platform: Option<String>,
}

#[derive(Args, Clone)]
pub struct DownloadArgs {
    #[command(flatten)]
    pub(crate) app: AppArgs,
    /// Where to save the package: a file path, or a directory for the default name
    /// (default: the current directory).
    #[arg(short, long)]
    pub(crate) output: Option<String>,
    /// External version identifier of the version to download (default: the latest).
    #[arg(long)]
    pub(crate) external_version_id: Option<String>,
    /// Platform to download for: iphone (iOS), ipad (iPadOS), appletv (tvOS), watchos,
    /// visionos, or macos.
    #[arg(long)]
    pub(crate) platform: Option<String>,
}

/// One package to fetch; `download` and `decrypt` both build it. A missing free license
/// is obtained on the way (the store refuses to purchase paid apps).
#[derive(Clone, Debug, Default)]
pub(crate) struct DownloadRequest {
    pub app: AppRef,
    /// A file path or a directory; empty for the current directory.
    pub output: String,
    /// Empty for the latest version.
    pub external_version_id: String,
    pub platform: Option<Platform>,
}

impl DownloadArgs {
    fn request(&self) -> Result<DownloadRequest, BoxError> {
        Ok(DownloadRequest {
            app: self.app.resolve()?,
            output: self.output.clone().unwrap_or_default(),
            external_version_id: self.external_version_id.clone().unwrap_or_default(),
            platform: parse_platform_filter(self.platform.as_deref())?,
        })
    }
}

#[derive(Args, Clone)]
pub struct ListPurchasesArgs {
    /// Maximum number of apps per page.
    #[arg(short = 'l', long, default_value_t = DEFAULT_OWNED_APPS_LIMIT)]
    pub(crate) max_results: i64,
    /// Page of owned apps to return.
    #[arg(short, long, default_value_t = 1)]
    pub(crate) page: i64,
    /// Filter by platform: iphone (iOS), ipad (iPadOS), appletv (tvOS), visionos, or macos.
    #[arg(long)]
    pub(crate) platform: Option<String>,
}

pub(crate) type AppResult<T> = ipatool_appstore::Result<T>;

/// The App Store calls the commands make (Go's `appstore.AppStore`), so tests can replace them.
pub(crate) trait Store {
    async fn account_info(&self) -> AppResult<Account>;
    /// Go's `Login` with the saved credentials, after an expired password token.
    async fn login(&self, account: &Account) -> AppResult<Account>;
    /// Go's `Search` in the account's storefront.
    async fn search(
        &self,
        account: &Account,
        term: &str,
        limit: i64,
        platform: Option<Platform>,
    ) -> AppResult<Vec<App>>;
    /// Go's `Lookup` in the account's storefront.
    async fn lookup(
        &self,
        account: &Account,
        query: &LookupQuery,
        platform: Option<Platform>,
    ) -> AppResult<App>;
    async fn purchase(
        &self,
        account: &mut Account,
        app: &App,
        platform: Option<Platform>,
    ) -> AppResult<()>;
    async fn download(&self, input: DownloadInput) -> AppResult<DownloadOutput>;
    async fn replicate_sinf(&self, sinfs: Vec<Sinf>, package: PathBuf) -> AppResult<()>;
    async fn owned_apps(&self, input: OwnedAppsInput) -> AppResult<OwnedAppsOutput>;
    async fn list_versions(
        &self,
        account: &Account,
        app: &App,
        platform: Option<Platform>,
    ) -> AppResult<ListVersionsOutput>;
    async fn get_version_metadata(
        &self,
        account: &Account,
        app: &App,
        version_id: &str,
        platform: Option<Platform>,
    ) -> AppResult<VersionMetadata>;
    /// The fork's `CatalogVersionHistory` in the account's storefront.
    async fn catalog_version_history(
        &self,
        account: &Account,
        app: &App,
        platform: Option<Platform>,
    ) -> AppResult<Vec<CatalogVersion>>;
}

/// Go's `countryCodeFromStoreFront` as `Lookup` and `CatalogVersionHistory` wrap it;
/// `Search` wraps it as "country code is invalid".
async fn account_country(
    session: &StoreSession<'_>,
    account: &Account,
    context: &str,
) -> AppResult<CountryCode> {
    session
        .client
        .country_code_from_store_front(&account.store_front)
        .await
        .map_err(|error| error.context(context))?
        .parse()
}

const COUNTRY_CONTEXT: &str = "failed to resolve the country code";

impl Store for StoreSession<'_> {
    async fn account_info(&self) -> AppResult<Account> {
        StoreSession::account_info(self).await
    }

    async fn login(&self, account: &Account) -> AppResult<Account> {
        let input = LoginInput {
            email: account.email.clone(),
            password: account.password.clone(),
            auth_code: String::new(),
        };
        Ok(self
            .client
            .native_login(&input, self.keychain(), &EmulatorStoreAmd)
            .await?
            .account)
    }

    async fn search(
        &self,
        account: &Account,
        term: &str,
        limit: i64,
        platform: Option<Platform>,
    ) -> AppResult<Vec<App>> {
        let country = account_country(self, account, "country code is invalid").await?;
        self.client.search(term, &country, limit, platform).await
    }

    async fn lookup(
        &self,
        account: &Account,
        query: &LookupQuery,
        platform: Option<Platform>,
    ) -> AppResult<App> {
        let country = account_country(self, account, COUNTRY_CONTEXT).await?;
        self.client.lookup(query, &country, platform).await
    }

    async fn purchase(
        &self,
        account: &mut Account,
        app: &App,
        platform: Option<Platform>,
    ) -> AppResult<()> {
        StoreSession::purchase(self, account, app, platform).await
    }

    async fn download(&self, input: DownloadInput) -> AppResult<DownloadOutput> {
        StoreSession::download(self, input).await
    }

    async fn replicate_sinf(&self, sinfs: Vec<Sinf>, package: PathBuf) -> AppResult<()> {
        self.client.replicate_sinf(sinfs, package).await
    }

    async fn owned_apps(&self, input: OwnedAppsInput) -> AppResult<OwnedAppsOutput> {
        self.client.owned_apps(input).await
    }

    async fn list_versions(
        &self,
        account: &Account,
        app: &App,
        platform: Option<Platform>,
    ) -> AppResult<ListVersionsOutput> {
        StoreSession::list_versions(self, account, app, platform).await
    }

    async fn get_version_metadata(
        &self,
        account: &Account,
        app: &App,
        version_id: &str,
        platform: Option<Platform>,
    ) -> AppResult<VersionMetadata> {
        StoreSession::get_version_metadata(self, account, app, version_id, platform).await
    }

    async fn catalog_version_history(
        &self,
        account: &Account,
        app: &App,
        platform: Option<Platform>,
    ) -> AppResult<Vec<CatalogVersion>> {
        let country = account_country(self, account, COUNTRY_CONTEXT).await?;
        self.client
            .catalog_version_history(app.id, &country, platform)
            .await
            .map_err(|error| match error {
                ipatool_appstore::Error::Status { status, .. } => ipatool_appstore::Error::Invalid(
                    format!("catalog version history returned HTTP {status}"),
                ),
                error => error,
            })
    }
}

/// Go's `purchaseCmd`: two attempts; any step failing with an expired password token
/// logs in again on the second. The account is read once and the refreshed one reused
/// (fork: `fix/reuse-account-across-retries`).
pub(crate) async fn purchase(
    args: &PurchaseArgs,
    store: &impl Store,
    out: &Output,
) -> Result<(), BoxError> {
    let app = args.app.resolve()?;
    let platform = parse_platform_filter(args.platform.as_deref())?;
    let mut account = store.account_info().await?;
    let mut token_expired = false;
    for attempt in 0..2 {
        match purchase_attempt(&app, platform, store, &mut account, token_expired).await {
            Ok(already_owned) => {
                out.info(json!({ "alreadyOwned": already_owned, "success": true }));
                return Ok(());
            }
            Err(error) if error.is_password_token_expired() && attempt == 0 => {
                token_expired = true;
            }
            Err(error) => return Err(error.into()),
        }
    }
    unreachable!("the second attempt returns")
}

/// One run of Go's `purchaseCmd` retry callback; `Ok(true)` when the app is already owned.
async fn purchase_attempt(
    target: &AppRef,
    platform: Option<Platform>,
    store: &impl Store,
    account: &mut Account,
    login: bool,
) -> AppResult<bool> {
    if login {
        *account = store.login(account).await?;
    }
    let mut app = App {
        id: target.app_id,
        ..App::default()
    };
    if !target.bundle_id.is_empty() {
        app = store
            .lookup(
                account,
                &LookupQuery::BundleId(target.bundle_id.clone()),
                platform,
            )
            .await?;
    }
    match store.purchase(account, &app, platform).await {
        Ok(()) => Ok(false),
        Err(error) if error.is_license_already_exists() => Ok(true),
        Err(error) => Err(error),
    }
}

/// Go's `listPurchasesCmd`: the flags are checked before the account is read; two attempts,
/// the second after logging in again when the token expired. The account is read once
/// (fork: `fix/reuse-account-across-retries`).
pub(crate) async fn list_purchases(
    args: &ListPurchasesArgs,
    store: &impl Store,
    out: &Output,
) -> Result<(), BoxError> {
    if args.page < 1 {
        return Err("page must be greater than 0".into());
    }
    if args.max_results < 1 {
        return Err("max results must be greater than 0".into());
    }
    if args.max_results > MAX_OWNED_APPS_LIMIT {
        return Err(format!("max results must not exceed {MAX_OWNED_APPS_LIMIT}").into());
    }
    let platform = parse_platform_filter(args.platform.as_deref())?;
    let mut account = store.account_info().await?;
    for attempt in 0..2 {
        if attempt == 1 {
            account = store.login(&account).await?;
        }
        let input = OwnedAppsInput {
            account: account.clone(),
            page: args.page,
            limit: args.max_results,
            platform,
        };
        match store.owned_apps(input).await {
            Ok(output) => {
                out.info(json!({
                    "count": output.count,
                    "totalCount": output.total_count,
                    "page": output.page,
                    "apps": output.results,
                }));
                return Ok(());
            }
            Err(error) if error.is_password_token_expired() && attempt == 0 => {}
            Err(error) => return Err(error.into()),
        }
    }
    unreachable!("the second attempt returns")
}

/// The platform flag; none (or empty) means every platform.
pub(crate) fn parse_platform_filter(value: Option<&str>) -> AppResult<Option<Platform>> {
    match value.filter(|value| !value.is_empty()) {
        None => Ok(None),
        Some(value) => value.parse().map(Some),
    }
}

/// What Go's `downloadCmd` carries from one retry to the next.
struct DownloadState {
    account: Account,
    token_expired: bool,
    purchase_required: bool,
    purchased: bool,
}

/// Up to three attempts; any step failing with an expired token logs in again, and a
/// missing license is obtained first.
pub(crate) async fn download(
    args: &DownloadArgs,
    store: &impl Store,
    interactive: bool,
    progress: Option<&str>,
    out: &Output,
) -> Result<(), BoxError> {
    let request = args.request()?;
    let (output, purchased) = download_run(&request, store, interactive, progress, out).await?;
    out.info(json!({
        "output": output.destination_path.display().to_string(),
        "purchased": purchased,
        "success": true,
    }));
    Ok(())
}

/// The `download` retry loop without the final JSON line: returns the downloaded package
/// and whether a license was obtained. `decrypt` reuses it.
pub(crate) async fn download_run(
    request: &DownloadRequest,
    store: &impl Store,
    interactive: bool,
    progress: Option<&str>,
    out: &Output,
) -> Result<(DownloadOutput, bool), BoxError> {
    let mode = progress::resolve_progress_mode(
        progress,
        std::env::var(progress::PROGRESS_ENVIRONMENT_VARIABLE)
            .ok()
            .as_deref(),
        &progress::ProgressEnvironment {
            json: out.is_json(),
            interactive,
            stdout_is_terminal: std::io::stdout().is_terminal(),
        },
    )?;
    let progress =
        progress::new_progress(mode, Box::new(std::io::stderr()), Box::new(Instant::now));
    download_with_progress(request, store, progress, out).await
}

/// [`download_run`] after the flag checks, reporting to `progress`.
pub(crate) async fn download_with_progress(
    request: &DownloadRequest,
    store: &impl Store,
    progress: Option<ProgressHandle>,
    out: &Output,
) -> Result<(DownloadOutput, bool), BoxError> {
    let mut state = DownloadState {
        account: store.account_info().await?,
        token_expired: false,
        purchase_required: false,
        purchased: false,
    };
    for attempt in 0..3 {
        let error = match download_attempt(request, store, progress.as_ref(), out, &mut state).await
        {
            Ok(output) => return Ok((output, state.purchased)),
            Err(error) => error,
        };
        state.token_expired = error.is_password_token_expired();
        let license_required = error.is_license_required();
        // A pending purchase stays pending until one succeeds.
        state.purchase_required |= license_required;
        let retry = state.token_expired || license_required;
        if attempt == 2 || !retry {
            return Err(error.into());
        }
    }
    unreachable!("the third attempt returns")
}

/// One run of Go's `downloadCmd` retry callback.
async fn download_attempt(
    request: &DownloadRequest,
    store: &impl Store,
    progress: Option<&ProgressHandle>,
    out: &Output,
    state: &mut DownloadState,
) -> AppResult<DownloadOutput> {
    let platform = request.platform;
    report_phase(progress, Phase::Resolving);
    if state.token_expired {
        state.account = store.login(&state.account).await?;
    }
    let mut app = App {
        id: request.app.app_id,
        bundle_id: request.app.bundle_id.clone(),
        ..App::default()
    };
    if !request.app.bundle_id.is_empty() {
        match store
            .lookup(
                &state.account,
                &LookupQuery::BundleId(request.app.bundle_id.clone()),
                platform,
            )
            .await
        {
            Ok(found) => app = found,
            // Delisted apps may still be downloadable by their numeric ID.
            Err(ipatool_appstore::Error::AppNotFound) if request.app.app_id != 0 => {}
            Err(error) => return Err(error),
        }
    }
    if state.purchase_required {
        report_phase(progress, Phase::Purchasing);
        if let Err(error) = store.purchase(&mut state.account, &app, platform).await
            && !error.is_license_already_exists()
        {
            return Err(error);
        }
        // Purchasing may persist a server-corrected storefront.
        state.account = store.account_info().await?;
        state.purchase_required = false;
        state.purchased = true;
        out.verbose(json!({ "success": true }), "purchase");
    }
    let output = store
        .download(DownloadInput {
            account: state.account.clone(),
            app,
            output_path: request.output.clone(),
            progress: progress.cloned(),
            external_version_id: request.external_version_id.clone(),
            platform,
            disable_parallel_download: false,
        })
        .await?;
    replicate_download_sinf(store, platform, &output).await?;
    Ok(output)
}

fn report_phase(progress: Option<&ProgressHandle>, phase: Phase) {
    if let Some(progress) = progress {
        progress.phase(phase);
    }
}

/// Go's `replicateDownloadSinf`.
pub(crate) async fn replicate_download_sinf(
    store: &impl Store,
    platform: Option<Platform>,
    output: &DownloadOutput,
) -> AppResult<()> {
    if platform == Some(Platform::MacOs) && output.sinfs.is_empty() {
        return Ok(());
    }
    store
        .replicate_sinf(output.sinfs.clone(), output.destination_path.clone())
        .await
}

#[cfg(test)]
mod tests;
