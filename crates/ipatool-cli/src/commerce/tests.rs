//! `download`, `purchase` and `list-purchases` against a scripted store.

#![allow(
    clippy::unused_async_trait_impl,
    clippy::assert_is_empty,
    clippy::items_after_statements,
    reason = "test fixtures"
)]

use std::cell::RefCell;
use std::collections::VecDeque;

use ipatool_appstore::Error;

use super::*;
use crate::app::MISSING_APP;
use crate::output::Format;

#[derive(Debug, Clone, PartialEq)]
enum Call {
    AccountInfo,
    Login(String),
    Lookup(String, Option<Platform>, String),
    Purchase(i64, Option<Platform>, String),
    Download(i64, String, Option<Platform>, String, String),
    Replicate(usize, PathBuf),
    OwnedApps(OwnedAppsInput),
}

#[derive(Default)]
struct Fake {
    calls: RefCell<Vec<Call>>,
    accounts: RefCell<VecDeque<AppResult<Account>>>,
    logins: RefCell<VecDeque<Account>>,
    lookups: RefCell<VecDeque<AppResult<App>>>,
    purchases: RefCell<VecDeque<AppResult<()>>>,
    downloads: RefCell<VecDeque<AppResult<DownloadOutput>>>,
    replicate_error: RefCell<Option<Error>>,
    owned: RefCell<VecDeque<AppResult<OwnedAppsOutput>>>,
    /// Per download: whether it had a progress and had parallel ranges turned off.
    download_options: RefCell<Vec<(bool, bool)>>,
}

impl Fake {
    fn calls(&self) -> Vec<Call> {
        self.calls.borrow().clone()
    }

    fn account(&self, token: &str, store_front: &str) {
        self.accounts.borrow_mut().push_back(Ok(Account {
            email: "user@example.com".to_owned(),
            password: "secret".to_owned(),
            password_token: token.to_owned(),
            store_front: store_front.to_owned(),
            ..Account::default()
        }));
    }

    fn output(&self, sinfs: usize) {
        self.downloads.borrow_mut().push_back(Ok(DownloadOutput {
            destination_path: PathBuf::from("/tmp/app.ipa"),
            sinfs: vec![Sinf::default(); sinfs],
        }));
    }
}

impl Store for Fake {
    async fn account_info(&self) -> AppResult<Account> {
        self.calls.borrow_mut().push(Call::AccountInfo);
        self.accounts
            .borrow_mut()
            .pop_front()
            .unwrap_or_else(|| Err(Error::Invalid("no account".to_owned())))
    }

    async fn login(&self, account: &Account) -> AppResult<Account> {
        self.calls
            .borrow_mut()
            .push(Call::Login(account.password_token.clone()));
        Ok(self
            .logins
            .borrow_mut()
            .pop_front()
            .expect("login scripted"))
    }

    async fn search(
        &self,
        _: &Account,
        _: &str,
        _: i64,
        _: Option<Platform>,
    ) -> AppResult<Vec<App>> {
        unreachable!("not a commerce command")
    }

    async fn lookup(
        &self,
        account: &Account,
        query: &LookupQuery,
        platform: Option<Platform>,
    ) -> AppResult<App> {
        let LookupQuery::BundleId(bundle_id) = query else {
            unreachable!("commands look up bundle identifiers")
        };
        self.calls.borrow_mut().push(Call::Lookup(
            bundle_id.clone(),
            platform,
            account.password_token.clone(),
        ));
        self.lookups
            .borrow_mut()
            .pop_front()
            .expect("lookup scripted")
    }

    async fn purchase(
        &self,
        account: &mut Account,
        app: &App,
        platform: Option<Platform>,
    ) -> AppResult<()> {
        self.calls.borrow_mut().push(Call::Purchase(
            app.id,
            platform,
            account.password_token.clone(),
        ));
        self.purchases
            .borrow_mut()
            .pop_front()
            .expect("purchase scripted")
    }

    async fn download(&self, input: DownloadInput) -> AppResult<DownloadOutput> {
        self.calls.borrow_mut().push(Call::Download(
            input.app.id,
            input.app.bundle_id.clone(),
            input.platform,
            input.account.password_token.clone(),
            input.account.store_front.clone(),
        ));
        self.download_options
            .borrow_mut()
            .push((input.progress.is_some(), input.disable_parallel_download));
        self.downloads
            .borrow_mut()
            .pop_front()
            .expect("download scripted")
    }

    async fn replicate_sinf(&self, sinfs: Vec<Sinf>, package: PathBuf) -> AppResult<()> {
        self.calls
            .borrow_mut()
            .push(Call::Replicate(sinfs.len(), package));
        self.replicate_error.borrow_mut().take().map_or(Ok(()), Err)
    }

    async fn owned_apps(&self, input: OwnedAppsInput) -> AppResult<OwnedAppsOutput> {
        self.calls.borrow_mut().push(Call::OwnedApps(input));
        self.owned
            .borrow_mut()
            .pop_front()
            .unwrap_or_else(|| Ok(OwnedAppsOutput::default()))
    }

    async fn list_versions(
        &self,
        _: &Account,
        _: &App,
        _: Option<Platform>,
    ) -> AppResult<ListVersionsOutput> {
        unreachable!("purchase and download do not list versions")
    }

    async fn get_version_metadata(
        &self,
        _: &Account,
        _: &App,
        _: &str,
        _: Option<Platform>,
    ) -> AppResult<VersionMetadata> {
        unreachable!("purchase and download do not read version metadata")
    }

    async fn catalog_version_history(
        &self,
        _: &Account,
        _: &App,
        _: Option<Platform>,
    ) -> AppResult<Vec<CatalogVersion>> {
        unreachable!("purchase and download do not read the catalog")
    }
}

fn out() -> Output {
    Output::new(Format::Json, false)
}

fn app(id: i64, bundle: &str) -> App {
    App {
        id,
        bundle_id: bundle.to_owned(),
        ..App::default()
    }
}

fn request(app_id: i64, bundle: &str, platform: Option<Platform>) -> DownloadRequest {
    DownloadRequest {
        app: AppRef {
            app_id,
            bundle_id: bundle.to_owned(),
        },
        platform,
        ..DownloadRequest::default()
    }
}

#[tokio::test]
async fn keeps_parallel_downloads_and_no_progress_by_default_with_json() {
    let fake = Fake::default();
    fake.account("t", "143441");
    fake.output(1);
    run_download(&fake, &request(42, "", None)).await.unwrap();
    assert_eq!(*fake.download_options.borrow(), [(false, false)]);
}

/// Without `--progress` an interactive session gets the bar, even with JSON output.
#[tokio::test]
async fn shows_the_bar_in_interactive_sessions_by_default() {
    let fake = Fake::default();
    fake.account("t", "143441");
    fake.output(1);
    download_run(&request(42, "", None), &fake, true, None, &out())
        .await
        .unwrap();
    assert_eq!(*fake.download_options.borrow(), [(true, false)]);
}

/// An invalid mode is rejected before the account is read.
#[tokio::test]
async fn rejects_an_invalid_progress_mode() {
    let fake = Fake::default();
    let error = download_run(&request(42, "", None), &fake, false, Some("fancy"), &out())
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "invalid progress mode 'fancy'; use auto, bar, json, plain, or none"
    );
    assert!(fake.calls().is_empty());
}

fn plain_progress() -> (ProgressHandle, crate::progress::tests::Buffer) {
    let out = crate::progress::tests::Buffer::default();
    let progress = crate::progress::new_progress(
        crate::progress::ProgressMode::Plain,
        Box::new(out.clone()),
        Box::new(Instant::now),
    )
    .unwrap();
    (progress, out)
}

/// Phases in plain mode, with the purchase retry.
#[tokio::test]
async fn reports_phases_in_plain_mode() {
    let fake = Fake::default();
    fake.account("t", "143441");
    fake.output(1);
    let (progress, lines) = plain_progress();
    download_with_progress(&request(42, "", None), &fake, Some(progress), &out())
        .await
        .unwrap();
    assert_eq!(lines.text(), "resolving\n");
    assert_eq!(*fake.download_options.borrow(), [(true, false)]);

    let fake = Fake::default();
    fake.account("t", "143441");
    fake.account("t", "143441");
    fake.downloads
        .borrow_mut()
        .push_back(Err(Error::LicenseRequired));
    fake.purchases.borrow_mut().push_back(Ok(()));
    fake.output(1);
    let (progress, lines) = plain_progress();
    download_with_progress(&request(42, "", None), &fake, Some(progress), &out())
        .await
        .unwrap();
    assert_eq!(lines.text(), "resolving\npurchasing\n");
}

async fn run_download(fake: &Fake, request: &DownloadRequest) -> Result<(), BoxError> {
    download_run(request, fake, false, None, &out())
        .await
        .map(|_| ())
}

#[tokio::test]
async fn uses_the_app_id_when_the_bundle_is_not_in_the_catalog() {
    let fake = Fake::default();
    fake.account("t", "143441");
    fake.lookups.borrow_mut().push_back(Err(Error::AppNotFound));
    fake.output(1);
    run_download(&fake, &request(42, "com.example.delisted", None))
        .await
        .unwrap();
    assert!(fake.calls().contains(&Call::Download(
        42,
        "com.example.delisted".to_owned(),
        None,
        "t".to_owned(),
        "143441".to_owned()
    )));
}

#[tokio::test]
async fn lets_a_found_bundle_take_precedence() {
    let fake = Fake::default();
    fake.account("t", "143441");
    fake.lookups
        .borrow_mut()
        .push_back(Ok(app(7, "com.example.app")));
    fake.output(1);
    run_download(&fake, &request(42, "com.example.app", None))
        .await
        .unwrap();
    assert!(fake.calls().contains(&Call::Download(
        7,
        "com.example.app".to_owned(),
        None,
        "t".to_owned(),
        "143441".to_owned()
    )));

    let fake = Fake::default();
    fake.account("t", "143441");
    fake.lookups
        .borrow_mut()
        .push_back(Ok(app(7, "com.example.app")));
    fake.output(1);
    run_download(&fake, &request(0, "com.example.app", None))
        .await
        .unwrap();
    assert!(matches!(fake.calls()[2], Call::Download(7, ..)));
}

#[tokio::test]
async fn does_not_look_up_an_explicit_app_id() {
    let fake = Fake::default();
    fake.account("t", "143441");
    fake.output(1);
    let mut args = request(42, "", None);
    args.external_version_id = "123".to_owned();
    run_download(&fake, &args).await.unwrap();
    assert!(
        !fake
            .calls()
            .iter()
            .any(|call| matches!(call, Call::Lookup(..)))
    );
}

#[tokio::test]
async fn keeps_lookup_errors() {
    for (app_id, error) in [
        (0, Error::AppNotFound),
        (42, Error::Invalid("request failed".to_owned())),
    ] {
        let text = error.to_string();
        let fake = Fake::default();
        fake.account("t", "143441");
        fake.lookups.borrow_mut().push_back(Err(error));
        let result = run_download(&fake, &request(app_id, "com.example.app", None)).await;
        assert_eq!(result.unwrap_err().to_string(), text);
        assert!(
            !fake
                .calls()
                .iter()
                .any(|call| matches!(call, Call::Download(..)))
        );
    }
}

#[tokio::test]
async fn requires_an_app_before_reading_the_account() {
    let fake = Fake::default();
    let download_args = DownloadArgs {
        app: AppArgs::default(),
        output: None,
        external_version_id: None,
        platform: None,
    };
    let error = download(&download_args, &fake, false, None, &out())
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), MISSING_APP);
    let purchase_args = PurchaseArgs {
        app: AppArgs::default(),
        platform: None,
    };
    let error = purchase(&purchase_args, &fake, &out()).await.unwrap_err();
    assert_eq!(error.to_string(), MISSING_APP);
    assert!(fake.calls().is_empty());
}

#[tokio::test]
async fn replicates_sinfs_except_for_macos_packages_without_them() {
    for (platform, sinfs, replicated) in [
        (Some(Platform::MacOs), 0, false),
        (Some(Platform::MacOs), 1, true),
        (None, 1, true),
        (None, 0, true),
    ] {
        let fake = Fake::default();
        fake.account("t", "143441");
        fake.output(sinfs);
        run_download(&fake, &request(42, "", platform))
            .await
            .unwrap();
        let did = fake
            .calls()
            .iter()
            .any(|call| matches!(call, Call::Replicate(..)));
        assert_eq!(did, replicated, "{platform:?} {sinfs}");
    }
    let fake = Fake::default();
    fake.account("t", "143441");
    fake.output(1);
    *fake.replicate_error.borrow_mut() = Some(Error::Invalid("replicate failed".to_owned()));
    let error = run_download(&fake, &request(42, "", None))
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "replicate failed");
}

#[tokio::test]
async fn keeps_the_platform_when_the_purchase_retry_downloads() {
    for platform in [Some(Platform::MacOs), Some(Platform::WatchOs)] {
        let fake = Fake::default();
        fake.account("t", "143441");
        fake.account("t", "143441");
        fake.downloads
            .borrow_mut()
            .push_back(Err(Error::LicenseRequired));
        fake.purchases.borrow_mut().push_back(Ok(()));
        fake.output(1);
        run_download(&fake, &request(42, "", platform))
            .await
            .unwrap();
        let calls = fake.calls();
        assert!(calls.contains(&Call::Purchase(42, platform, "t".to_owned())));
        let downloads: Vec<_> = calls
            .iter()
            .filter(|call| matches!(call, Call::Download(..)))
            .collect();
        assert_eq!(downloads.len(), 2);
        assert!(
            downloads
                .iter()
                .all(|call| matches!(call, Call::Download(_, _, p, ..) if *p == platform))
        );
    }
}

#[tokio::test]
async fn reports_a_refused_purchase() {
    let fake = Fake::default();
    fake.account("t", "143441");
    fake.downloads
        .borrow_mut()
        .push_back(Err(Error::LicenseRequired));
    fake.purchases.borrow_mut().push_back(Err(Error::Invalid(
        "purchasing paid apps is not supported".to_owned(),
    )));
    let error = run_download(&fake, &request(42, "", None))
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "purchasing paid apps is not supported");
    let downloads = fake
        .calls()
        .iter()
        .filter(|call| matches!(call, Call::Download(..)))
        .count();
    assert_eq!(downloads, 1);
}

#[tokio::test]
async fn keeps_the_pending_purchase_after_refreshing_authentication() {
    let fake = Fake::default();
    fake.account("old", "143441");
    fake.account("new", "143441");
    fake.logins.borrow_mut().push_back(Account {
        password_token: "new".to_owned(),
        store_front: "143441".to_owned(),
        ..Account::default()
    });
    fake.downloads
        .borrow_mut()
        .push_back(Err(Error::PasswordTokenExpired));
    fake.downloads
        .borrow_mut()
        .push_back(Err(Error::LicenseRequired));
    fake.purchases.borrow_mut().push_back(Ok(()));
    fake.output(1);
    run_download(&fake, &request(42, "", None)).await.unwrap();
    let calls = fake.calls();
    assert_eq!(
        calls,
        [
            Call::AccountInfo,
            Call::Download(
                42,
                String::new(),
                None,
                "old".to_owned(),
                "143441".to_owned()
            ),
            Call::Login("old".to_owned()),
            Call::Download(
                42,
                String::new(),
                None,
                "new".to_owned(),
                "143441".to_owned()
            ),
            Call::Purchase(42, None, "new".to_owned()),
            Call::AccountInfo,
            Call::Download(
                42,
                String::new(),
                None,
                "new".to_owned(),
                "143441".to_owned()
            ),
            Call::Replicate(1, PathBuf::from("/tmp/app.ipa")),
        ]
    );
}

#[tokio::test]
async fn logs_in_again_when_the_purchase_finds_an_expired_token() {
    let fake = Fake::default();
    fake.account("old", "143441");
    fake.account("new", "143441");
    fake.logins.borrow_mut().push_back(Account {
        password_token: "new".to_owned(),
        store_front: "143441".to_owned(),
        ..Account::default()
    });
    fake.downloads
        .borrow_mut()
        .push_back(Err(Error::LicenseRequired));
    fake.purchases
        .borrow_mut()
        .push_back(Err(Error::PasswordTokenExpired));
    fake.purchases.borrow_mut().push_back(Ok(()));
    fake.output(1);
    run_download(&fake, &request(42, "", None)).await.unwrap();
    let download = |token: &str| {
        Call::Download(
            42,
            String::new(),
            None,
            token.to_owned(),
            "143441".to_owned(),
        )
    };
    assert_eq!(
        fake.calls(),
        [
            Call::AccountInfo,
            download("old"),
            Call::Purchase(42, None, "old".to_owned()),
            Call::Login("old".to_owned()),
            Call::Purchase(42, None, "new".to_owned()),
            Call::AccountInfo,
            download("new"),
            Call::Replicate(1, PathBuf::from("/tmp/app.ipa")),
        ]
    );
}

#[tokio::test]
async fn stops_after_three_attempts() {
    let fake = Fake::default();
    fake.account("t", "143441");
    for _ in 0..3 {
        fake.logins.borrow_mut().push_back(Account::default());
        fake.downloads
            .borrow_mut()
            .push_back(Err(Error::PasswordTokenExpired));
    }
    let error = run_download(&fake, &request(42, "", None))
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "password token is expired");
    let downloads = fake
        .calls()
        .iter()
        .filter(|call| matches!(call, Call::Download(..)))
        .count();
    assert_eq!(downloads, 3);
}

#[tokio::test]
async fn downloads_with_the_storefront_saved_by_the_purchase() {
    let fake = Fake::default();
    fake.account("t", "143441");
    fake.account("t", "143444");
    fake.downloads
        .borrow_mut()
        .push_back(Err(Error::LicenseRequired));
    fake.purchases
        .borrow_mut()
        .push_back(Err(Error::LicenseAlreadyExists));
    fake.output(1);
    run_download(&fake, &request(42, "", None)).await.unwrap();
    assert!(fake.calls().contains(&Call::Download(
        42,
        String::new(),
        None,
        "t".to_owned(),
        "143444".to_owned()
    )));
}

#[tokio::test]
async fn returns_an_account_read_error_before_downloading() {
    let fake = Fake::default();
    let error = run_download(&fake, &request(42, "", None))
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "no account");
    assert_eq!(fake.calls(), [Call::AccountInfo]);
}

fn purchase_args(app_id: i64, bundle: &str, platform: Option<Platform>) -> PurchaseArgs {
    PurchaseArgs {
        app: AppArgs::new(app_id, bundle),
        platform: platform.map(|platform| platform.to_string()),
    }
}

#[tokio::test]
async fn purchases_by_app_id_or_bundle() {
    let fake = Fake::default();
    fake.account("t", "143441");
    fake.purchases
        .borrow_mut()
        .push_back(Err(Error::LicenseAlreadyExists));
    purchase(&purchase_args(42, "", None), &fake, &out())
        .await
        .unwrap();
    assert_eq!(
        fake.calls(),
        [Call::AccountInfo, Call::Purchase(42, None, "t".to_owned())]
    );

    let fake = Fake::default();
    fake.account("t", "143441");
    fake.lookups
        .borrow_mut()
        .push_back(Ok(app(7, "com.example.app")));
    fake.purchases.borrow_mut().push_back(Ok(()));
    purchase(
        &purchase_args(42, "com.example.app", Some(Platform::MacOs)),
        &fake,
        &out(),
    )
    .await
    .unwrap();
    assert_eq!(
        fake.calls(),
        [
            Call::AccountInfo,
            Call::Lookup(
                "com.example.app".to_owned(),
                Some(Platform::MacOs),
                "t".to_owned()
            ),
            Call::Purchase(7, Some(Platform::MacOs), "t".to_owned()),
        ]
    );
}

#[tokio::test]
async fn purchase_logs_in_again_once_after_an_expired_token() {
    let fake = Fake::default();
    fake.account("old", "143441");
    fake.logins.borrow_mut().push_back(Account {
        password_token: "new".to_owned(),
        ..Account::default()
    });
    fake.purchases
        .borrow_mut()
        .push_back(Err(Error::PasswordTokenExpired));
    fake.purchases
        .borrow_mut()
        .push_back(Err(Error::PasswordTokenExpired));
    let error = purchase(&purchase_args(42, "", None), &fake, &out())
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "password token is expired");
    assert_eq!(
        fake.calls(),
        [
            Call::AccountInfo,
            Call::Purchase(42, None, "old".to_owned()),
            Call::Login("old".to_owned()),
            Call::Purchase(42, None, "new".to_owned()),
        ]
    );
}

#[tokio::test]
async fn purchase_logs_in_again_when_the_lookup_finds_an_expired_token() {
    let fake = Fake::default();
    fake.account("old", "143441");
    fake.logins.borrow_mut().push_back(Account {
        password_token: "new".to_owned(),
        ..Account::default()
    });
    fake.lookups
        .borrow_mut()
        .push_back(Err(Error::PasswordTokenExpired));
    fake.lookups
        .borrow_mut()
        .push_back(Ok(app(7, "com.example.app")));
    fake.purchases.borrow_mut().push_back(Ok(()));
    purchase(&purchase_args(0, "com.example.app", None), &fake, &out())
        .await
        .unwrap();
    let lookup = |token: &str| Call::Lookup("com.example.app".to_owned(), None, token.to_owned());
    assert_eq!(
        fake.calls(),
        [
            Call::AccountInfo,
            lookup("old"),
            Call::Login("old".to_owned()),
            lookup("new"),
            Call::Purchase(7, None, "new".to_owned()),
        ]
    );
}

#[tokio::test]
async fn purchase_reads_the_account_once_and_reuses_the_refreshed_account_on_retry() {
    let fake = Fake::default();
    fake.account("stored", "143441");
    fake.logins.borrow_mut().push_back(Account {
        email: "user@example.com".to_owned(),
        password_token: "refreshed-token".to_owned(),
        store_front: "143441".to_owned(),
        ..Account::default()
    });
    fake.purchases
        .borrow_mut()
        .push_back(Err(Error::PasswordTokenExpired));
    fake.purchases.borrow_mut().push_back(Ok(()));
    purchase(&purchase_args(123_456_789, "", None), &fake, &out())
        .await
        .unwrap();
    assert_eq!(
        fake.calls(),
        [
            Call::AccountInfo,
            Call::Purchase(123_456_789, None, "stored".to_owned()),
            Call::Login("stored".to_owned()),
            Call::Purchase(123_456_789, None, "refreshed-token".to_owned()),
        ]
    );
}

fn list_args(page: i64, max_results: i64, platform: &str) -> ListPurchasesArgs {
    ListPurchasesArgs {
        max_results,
        page,
        platform: Some(platform.to_owned()).filter(|platform| !platform.is_empty()),
    }
}

fn owned_input(token: &str, platform: Option<Platform>) -> OwnedAppsInput {
    OwnedAppsInput {
        account: Account {
            email: "user@example.com".to_owned(),
            password: "secret".to_owned(),
            password_token: token.to_owned(),
            store_front: "143441".to_owned(),
            ..Account::default()
        },
        page: 1,
        limit: DEFAULT_OWNED_APPS_LIMIT,
        platform,
    }
}

#[tokio::test]
async fn list_purchases_passes_the_platform_filter_to_owned_apps() {
    for (value, expected) in [
        ("", None),
        ("ios", Some(Platform::IPhone)),
        ("ipados", Some(Platform::IPad)),
        ("tvos", Some(Platform::AppleTv)),
        ("visionos", Some(Platform::VisionOs)),
        ("macos", Some(Platform::MacOs)),
    ] {
        let fake = Fake::default();
        fake.account("t", "143441");
        list_purchases(
            &list_args(1, DEFAULT_OWNED_APPS_LIMIT, value),
            &fake,
            &out(),
        )
        .await
        .unwrap();
        assert_eq!(
            fake.calls(),
            [
                Call::AccountInfo,
                Call::OwnedApps(owned_input("t", expected))
            ],
            "{value:?}"
        );
    }
}

#[tokio::test]
async fn list_purchases_rejects_invalid_flags_before_accessing_the_account() {
    for (args, text) in [
        (list_args(1, 10, "invalid"), r#"invalid platform "invalid""#),
        (list_args(1, 10, "unknown"), r#"invalid platform "unknown""#),
        (list_args(1, 10, "UNKNOWN"), r#"invalid platform "UNKNOWN""#),
        (list_args(0, 10, ""), "page must be greater than 0"),
        (list_args(1, 0, ""), "max results must be greater than 0"),
        (list_args(1, 101, ""), "max results must not exceed 100"),
    ] {
        let fake = Fake::default();
        let error = list_purchases(&args, &fake, &out()).await.unwrap_err();
        assert_eq!(error.to_string(), text);
        assert!(fake.calls().is_empty());
    }
}

#[tokio::test]
async fn list_purchases_logs_in_again_once_after_an_expired_token() {
    let fake = Fake::default();
    fake.account("old", "143441");
    let refreshed = owned_input("new", None).account;
    fake.logins.borrow_mut().push_back(refreshed.clone());
    fake.owned
        .borrow_mut()
        .push_back(Err(Error::PasswordTokenExpired));
    list_purchases(&list_args(1, 10, ""), &fake, &out())
        .await
        .unwrap();
    assert_eq!(
        fake.calls(),
        [
            Call::AccountInfo,
            Call::OwnedApps(owned_input("old", None)),
            Call::Login("old".to_owned()),
            Call::OwnedApps(owned_input("new", None)),
        ]
    );

    let fake = Fake::default();
    fake.account("old", "143441");
    fake.logins.borrow_mut().push_back(refreshed);
    for _ in 0..2 {
        fake.owned
            .borrow_mut()
            .push_back(Err(Error::PasswordTokenExpired));
    }
    let error = list_purchases(&list_args(1, 10, ""), &fake, &out())
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "password token is expired");
    assert_eq!(fake.calls().len(), 4);
}

#[test]
fn parses_the_flags() {
    use clap::Parser;

    let crate::Cli { command, .. } =
        crate::Cli::try_parse_from(["ipatool", "list-purchases"]).unwrap();
    let crate::Command::ListPurchases(args) = command else {
        panic!("list-purchases parses");
    };
    assert_eq!((args.page, args.max_results, args.platform), (1, 10, None));
    let crate::Cli { command, .. } = crate::Cli::try_parse_from([
        "ipatool",
        "list-purchases",
        "-p",
        "2",
        "-l",
        "5",
        "--platform",
        "macos",
    ])
    .unwrap();
    let crate::Command::ListPurchases(args) = command else {
        panic!("list-purchases parses");
    };
    assert_eq!(
        (args.page, args.max_results, args.platform.as_deref()),
        (2, 5, Some("macos"))
    );

    // `--progress` is global, so it may come before the subcommand.
    for argv in [
        &[
            "ipatool",
            "--progress",
            "none",
            "download",
            "com.example.app",
        ][..],
        &[
            "ipatool",
            "download",
            "-b",
            "com.example.app",
            "--progress",
            "none",
        ],
    ] {
        let cli = crate::Cli::try_parse_from(argv).unwrap();
        assert_eq!(cli.progress.as_deref(), Some("none"), "{argv:?}");
        let crate::Command::Download(args) = cli.command else {
            panic!("download parses");
        };
        assert_eq!(args.app.resolve().unwrap().bundle_id, "com.example.app");
    }
    let crate::Cli { command, .. } = crate::Cli::try_parse_from([
        "ipatool",
        "download",
        "42",
        "-o",
        "/tmp/out",
        "--external-version-id",
        "9",
        "--platform",
        "macos",
    ])
    .unwrap();
    let crate::Command::Download(args) = command else {
        panic!("download parses");
    };
    let request = args.request().unwrap();
    assert_eq!(request.app.app_id, 42);
    assert_eq!(request.output, "/tmp/out");
    assert_eq!(request.external_version_id, "9");
    assert_eq!(request.platform, Some(Platform::MacOs));
}
