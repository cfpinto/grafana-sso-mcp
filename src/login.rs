//! Interactive SSO login in a visible browser window.
//!
//! Each login starts the installed Chrome-family browser with an empty profile in a temporary
//! directory. That directory is deleted when the login ends, so the identity provider's session
//! never outlives the window. Only cookies of the Grafana host are kept.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use chromiumoxide::browser::{Browser, BrowserConfig};
use futures::StreamExt;
use url::Url;

use crate::session::{Cookie, SESSION_COOKIE, Session};

/// How long the user has to finish the SSO flow.
pub const LOGIN_TIMEOUT: Duration = Duration::from_secs(5 * 60);

#[derive(Debug, Clone)]
pub struct LoginOptions {
    pub grafana_url: String,
    pub login_path: String,
    /// `chrome`, `brave`, `msedge`, `chromium`, or a path to the executable. None: autodetect.
    pub browser: Option<String>,
}

/// The URL that starts SSO. Grafana's `/login` page only waits for a click, so the browser goes
/// straight to the provider route.
pub fn entry_url(grafana_url: &str, login_path: &str) -> String {
    let path = login_path.trim();
    let path = if path.is_empty() {
        crate::config::DEFAULT_LOGIN_PATH
    } else {
        path
    };
    format!(
        "{}/{}",
        grafana_url.trim_end_matches('/'),
        path.trim_start_matches('/')
    )
}

/// Scheme, host and path only: OAuth redirects carry codes and state in the query.
pub fn redact(raw: &str) -> String {
    match Url::parse(raw) {
        Ok(u) => format!(
            "{}://{}{}",
            u.scheme(),
            u.host_str().unwrap_or(""),
            u.path()
        ),
        Err(_) => raw.split(['?', '#']).next().unwrap_or("").to_string(),
    }
}

/// True when a cookie for `domain` would be sent to `host`.
pub fn domain_matches(domain: &str, host: &str) -> bool {
    let d = domain.trim_start_matches('.').to_ascii_lowercase();
    let h = host.to_ascii_lowercase();
    !d.is_empty() && (h == d || h.ends_with(&format!(".{d}")))
}

/// The browser is past the login screen: on the Grafana site, not on a `/login` page.
pub fn reached_grafana(current: &str, grafana_url: &str) -> bool {
    let (Ok(cur), Ok(base)) = (Url::parse(current), Url::parse(grafana_url)) else {
        return false;
    };
    cur.scheme() == base.scheme()
        && cur.host_str() == base.host_str()
        && cur.port_or_known_default() == base.port_or_known_default()
        && cur.path().starts_with(base.path().trim_end_matches('/'))
        && !cur.path().trim_end_matches('/').ends_with("/login")
}

fn known_browser(name: &str) -> Option<PathBuf> {
    let (mac, linux): (&str, &[&str]) = match name.to_ascii_lowercase().as_str() {
        "chrome" => (
            "Google Chrome.app/Contents/MacOS/Google Chrome",
            &["google-chrome", "google-chrome-stable"],
        ),
        "brave" => (
            "Brave Browser.app/Contents/MacOS/Brave Browser",
            &["brave-browser", "brave"],
        ),
        "msedge" | "edge" => (
            "Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            &["microsoft-edge", "microsoft-edge-stable"],
        ),
        "chromium" => (
            "Chromium.app/Contents/MacOS/Chromium",
            &["chromium", "chromium-browser"],
        ),
        _ => return None,
    };
    let app = PathBuf::from("/Applications").join(mac);
    if app.is_file() {
        return Some(app);
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .flat_map(|d| linux.iter().map(move |n| d.join(n)))
        .find(|p| p.is_file())
}

fn executable(choice: &Option<String>) -> Result<Option<PathBuf>> {
    let Some(c) = choice else { return Ok(None) };
    if c.contains('/') {
        return Ok(Some(PathBuf::from(c)));
    }
    known_browser(c)
        .map(Some)
        .ok_or_else(|| anyhow!("browser {c:?} not found; set MCP_GRAFANA_BROWSER to chrome, brave, msedge, chromium or a path"))
}

/// Open a visible window at the SSO entry route and wait until Grafana has issued its session
/// cookie and the window is back on Grafana. Returns the session without saving it.
pub async fn browser_login(opts: &LoginOptions) -> Result<Session> {
    let base = opts.grafana_url.trim_end_matches('/').to_string();
    let host = Url::parse(&base)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .with_context(|| format!("GRAFANA_URL {base:?} has no host"))?;
    let entry = entry_url(&base, &opts.login_path);

    let profile = tempfile::Builder::new()
        .prefix("grafana-sso-mcp-login-")
        .tempdir()
        .context("creating a temporary browser profile")?;
    let mut builder = BrowserConfig::builder()
        .with_head()
        .viewport(None)
        .user_data_dir(profile.path())
        .launch_timeout(Duration::from_secs(30));
    if let Some(exe) = executable(&opts.browser)? {
        builder = builder.chrome_executable(exe);
    }
    let config = builder.build().map_err(|e| {
        anyhow!("no Chrome-family browser found ({e}); install Chrome or set MCP_GRAFANA_BROWSER")
    })?;

    let (mut browser, mut handler) = Browser::launch(config)
        .await
        .context("starting the login browser")?;
    let events = tokio::spawn(async move { while handler.next().await.is_some() {} });

    eprintln!(
        "[grafana-sso-mcp] SSO login: a browser window opens at {}",
        redact(&entry)
    );
    eprintln!("[grafana-sso-mcp] Finish the login there. Waiting up to 5 minutes.");
    let result = wait_for_session(&browser, &events, &entry, &base, &host).await;

    let _ = browser.close().await;
    let _ = tokio::time::timeout(Duration::from_secs(5), browser.wait()).await;
    events.abort();
    drop(profile); // deletes the temporary profile and every IdP cookie in it
    result
}

async fn wait_for_session(
    browser: &Browser,
    events: &tokio::task::JoinHandle<()>,
    entry: &str,
    base: &str,
    host: &str,
) -> Result<Session> {
    let page = browser
        .new_page(entry)
        .await
        .context("opening the login page")?;
    let deadline = Instant::now() + LOGIN_TIMEOUT;
    let mut last = entry.to_string();
    loop {
        tokio::time::sleep(Duration::from_millis(500)).await;
        if events.is_finished() {
            bail!("the SSO login window was closed before the login finished");
        }
        if Instant::now() > deadline {
            bail!(
                "no Grafana session after {} minutes (last page: {})",
                LOGIN_TIMEOUT.as_secs() / 60,
                redact(&last)
            );
        }
        let current = match page.url().await {
            Ok(Some(u)) => u,
            Ok(None) => continue,
            Err(_) => bail!("the SSO login window was closed before the login finished"),
        };
        last = current.clone();
        if !reached_grafana(&current, base) {
            continue;
        }
        let Ok(cookies) = browser.get_cookies().await else {
            continue;
        };
        let ours: Vec<_> = cookies
            .into_iter()
            .filter(|c| !c.value.is_empty() && domain_matches(&c.domain, host))
            .collect();
        let Some(token) = ours
            .iter()
            .find(|c| c.name == SESSION_COOKIE)
            .map(|c| c.value.clone())
        else {
            continue;
        };
        let extra = ours
            .into_iter()
            .filter(|c| c.name != SESSION_COOKIE)
            .map(|c| Cookie {
                name: c.name,
                value: c.value,
            })
            .collect();
        tracing::info!("SSO login finished; Grafana session received");
        return Ok(Session::new(
            base,
            token,
            extra,
            chrono::Duration::hours(23),
            "login",
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_url_joins_paths() {
        assert_eq!(
            entry_url("https://g.example.com", ""),
            "https://g.example.com/login/generic_oauth"
        );
        assert_eq!(
            entry_url("https://g.example.com/", "/login/sso"),
            "https://g.example.com/login/sso"
        );
        assert_eq!(
            entry_url("https://g.example.com/grafana", "login/sso"),
            "https://g.example.com/grafana/login/sso"
        );
    }

    #[test]
    fn redact_drops_query_and_fragment() {
        assert_eq!(
            redact("https://idp.example.com/authorize?code=secret&state=x#f"),
            "https://idp.example.com/authorize"
        );
    }

    #[test]
    fn cookie_domains() {
        assert!(domain_matches(".g.example.com", "g.example.com"));
        assert!(domain_matches("example.com", "g.example.com"));
        assert!(!domain_matches(
            "login.microsoftonline.com",
            "g.example.com"
        ));
        assert!(!domain_matches("ample.com", "g.example.com"));
    }

    #[test]
    fn login_completion() {
        let g = "https://g.example.com";
        assert!(reached_grafana("https://g.example.com/", g));
        assert!(reached_grafana("https://g.example.com/d/abc?x=1", g));
        assert!(!reached_grafana("https://g.example.com/login", g));
        assert!(!reached_grafana("https://g.example.com/login/", g));
        assert!(!reached_grafana("https://idp.example.com/", g));
        assert!(!reached_grafana(
            "https://g.example.com/x",
            "https://g.example.com/grafana"
        ));
    }
}
