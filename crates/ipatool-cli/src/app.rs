//! The app a command acts on: a positional bundle identifier, numeric App Store ID or App
//! Store URL, or the `-b`/`-i` flags.

use clap::Args;

use crate::BoxError;

pub(crate) const MISSING_APP: &str =
    "name the app: a bundle identifier, an App Store ID or an App Store URL";

#[derive(Args, Clone, Debug, Default)]
pub struct AppArgs {
    /// The app: a bundle identifier, a numeric App Store ID or an App Store URL.
    #[arg(value_name = "APP", conflicts_with_all = ["bundle_identifier", "app_id"])]
    app: Option<String>,
    /// Bundle identifier of the app.
    #[arg(short, long)]
    bundle_identifier: Option<String>,
    /// Numeric App Store ID of the app (with -b, used when the bundle identifier is not
    /// found, as for a delisted app).
    #[arg(short = 'i', long)]
    app_id: Option<i64>,
}

/// The app as the store calls take it: an ID (0 when unknown) and a bundle identifier
/// (empty when unknown); at least one is set.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppRef {
    pub app_id: i64,
    pub bundle_id: String,
}

impl AppArgs {
    #[cfg(test)]
    pub(crate) fn new(app_id: i64, bundle_id: &str) -> Self {
        Self {
            app: None,
            bundle_identifier: Some(bundle_id.to_owned()).filter(|id| !id.is_empty()),
            app_id: Some(app_id).filter(|&id| id != 0),
        }
    }

    pub fn resolve(&self) -> Result<AppRef, BoxError> {
        let app = match &self.app {
            Some(raw) => parse_app(raw)?,
            None => AppRef {
                app_id: self.app_id.unwrap_or_default(),
                bundle_id: self.bundle_identifier.clone().unwrap_or_default(),
            },
        };
        if app.app_id == 0 && app.bundle_id.is_empty() {
            return Err(MISSING_APP.into());
        }
        Ok(app)
    }
}

/// An App Store URL (`…/id<digits>`), a numeric App Store ID, or else a bundle identifier.
pub fn parse_app(raw: &str) -> Result<AppRef, BoxError> {
    if raw.starts_with("http://") || raw.starts_with("https://") {
        let digits = app_id_from_url(raw).ok_or_else(|| format!("no /id<digits> in url {raw}"))?;
        return Ok(AppRef {
            app_id: parse_app_id(digits)?,
            bundle_id: String::new(),
        });
    }
    if !raw.is_empty() && raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return Ok(AppRef {
            app_id: parse_app_id(raw)?,
            bundle_id: String::new(),
        });
    }
    Ok(AppRef {
        app_id: 0,
        bundle_id: raw.to_owned(),
    })
}

fn parse_app_id(digits: &str) -> Result<i64, BoxError> {
    digits
        .parse()
        .map_err(|error| format!("invalid app ID {digits}: {error}").into())
}

/// The digits after the first `/id` in an App Store URL's path.
fn app_id_from_url(url: &str) -> Option<&str> {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let path = rest
        .find(['/', '?', '#'])
        .filter(|&at| rest[at..].starts_with('/'))
        .map_or("", |slash| &rest[slash..]);
    let path = path.split(['?', '#']).next().unwrap_or_default();
    path.match_indices("/id").find_map(|(at, _)| {
        let digits = &path[at + 3..];
        let end = digits
            .find(|ch: char| !ch.is_ascii_digit())
            .unwrap_or(digits.len());
        (end > 0).then(|| &digits[..end])
    })
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    #[derive(Parser)]
    struct Wrapper {
        #[command(flatten)]
        app: AppArgs,
    }

    fn resolve(args: &[&str]) -> Result<AppRef, String> {
        let parsed = Wrapper::try_parse_from(std::iter::once("x").chain(args.iter().copied()))
            .map_err(|error| error.kind().to_string())?;
        parsed.app.resolve().map_err(|error| error.to_string())
    }

    fn app(app_id: i64, bundle_id: &str) -> AppRef {
        AppRef {
            app_id,
            bundle_id: bundle_id.to_owned(),
        }
    }

    #[test]
    fn app_store_urls() {
        assert_eq!(
            app_id_from_url("https://apps.apple.com/us/app/google-home/id680819774?l=en"),
            Some("680819774")
        );
        assert_eq!(
            app_id_from_url("https://apps.apple.com/app/idx/id42"),
            Some("42")
        );
        assert_eq!(app_id_from_url("https://apps.apple.com/us/app/x"), None);
        assert_eq!(app_id_from_url("https://example.com?q=/id5"), None);
        assert_eq!(
            parse_app("https://apps.apple.com/us/app/x")
                .unwrap_err()
                .to_string(),
            "no /id<digits> in url https://apps.apple.com/us/app/x"
        );
    }

    #[test]
    fn positional_or_flags() {
        assert_eq!(resolve(&["com.a.b"]), Ok(app(0, "com.a.b")));
        assert_eq!(resolve(&["42"]), Ok(app(42, "")));
        assert_eq!(
            resolve(&["https://apps.apple.com/us/app/x/id680819774"]),
            Ok(app(680_819_774, ""))
        );
        assert_eq!(resolve(&["-b", "com.a.b"]), Ok(app(0, "com.a.b")));
        assert_eq!(
            resolve(&["-i", "42", "-b", "com.a.b"]),
            Ok(app(42, "com.a.b"))
        );
        assert_eq!(resolve(&[]), Err(MISSING_APP.to_owned()));
        assert!(resolve(&["com.a.b", "-b", "com.c.d"]).is_err());
    }
}
