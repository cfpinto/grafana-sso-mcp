//! The Grafana session on disk: one JSON file, mode 0600, written atomically.
//! Only Grafana-domain cookies are ever stored; nothing from the identity provider.

use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use chrono::{DateTime, Duration, TimeZone, Utc};
use serde::{Deserialize, Serialize};

/// Grafana's session cookie. The hyphenated `grafana-session` that some 401s set is a
/// different cookie and is kept under its own name.
pub const SESSION_COOKIE: &str = "grafana_session";
pub const EXPIRY_COOKIE: &str = "grafana_session_expiry";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cookie {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub grafana_url: String,
    pub session_cookie: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_session_cookies: Vec<Cookie>,
    pub cached_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub updated_by: String,
}

impl Session {
    pub fn new(
        grafana_url: &str,
        session_cookie: String,
        extra: Vec<Cookie>,
        fallback: Duration,
        by: &str,
    ) -> Session {
        let now = Utc::now();
        Session {
            grafana_url: grafana_url.trim_end_matches('/').to_string(),
            session_cookie,
            expires_at: expiry(&extra, now, fallback),
            extra_session_cookies: extra,
            cached_at: now,
            updated_by: by.to_string(),
        }
    }

    /// The `Cookie` header value: the session cookie first, then every extra cookie.
    pub fn cookie_header(&self) -> String {
        std::iter::once(format!("{SESSION_COOKIE}={}", self.session_cookie))
            .chain(
                self.extra_session_cookies
                    .iter()
                    .map(|c| format!("{}={}", c.name, c.value)),
            )
            .collect::<Vec<_>>()
            .join("; ")
    }

    /// Insert or replace an extra cookie; true when the stored value changed.
    pub fn set_extra(&mut self, name: &str, value: &str) -> bool {
        match self
            .extra_session_cookies
            .iter_mut()
            .find(|c| c.name == name)
        {
            Some(c) if c.value == value => false,
            Some(c) => {
                c.value = value.to_string();
                true
            }
            None => {
                self.extra_session_cookies.push(Cookie {
                    name: name.into(),
                    value: value.into(),
                });
                true
            }
        }
    }

    /// Adopt a renewed session token (and its expiry, when Grafana sent one).
    pub fn renew(&mut self, token: &str, expiry_value: Option<&str>, by: &str) {
        self.session_cookie = token.to_string();
        if let Some(e) = expiry_value {
            self.set_extra(EXPIRY_COOKIE, e);
        }
        self.expires_at = expiry(
            &self.extra_session_cookies,
            Utc::now(),
            Duration::minutes(10),
        );
        self.updated_by = by.to_string();
    }
}

/// When the cached entry goes stale: Grafana's `grafana_session_expiry` (a Unix time) less 30 s,
/// or `now + fallback` when that cookie is missing, invalid or already past.
pub fn expiry(cookies: &[Cookie], now: DateTime<Utc>, fallback: Duration) -> DateTime<Utc> {
    cookies
        .iter()
        .find(|c| c.name == EXPIRY_COOKIE)
        .and_then(|c| c.value.parse::<i64>().ok())
        .filter(|ts| *ts > 0)
        .and_then(|ts| Utc.timestamp_opt(ts, 0).single())
        .map(|t| t - Duration::seconds(30))
        .filter(|t| *t > now)
        .unwrap_or(now + fallback)
}

/// The cached session for `grafana_url`, or None when the file is missing, unreadable, corrupt or
/// for another Grafana. Expiry is not checked: a stale token may still be renewable.
pub fn load(path: &Path, grafana_url: &str) -> Option<Session> {
    let data = std::fs::read(path).ok()?;
    let session: Session = match serde_json::from_slice(&data) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "ignoring unreadable session cache");
            return None;
        }
    };
    (session.grafana_url == grafana_url.trim_end_matches('/')).then_some(session)
}

/// Write the session atomically with mode 0600 (directory 0700).
pub fn save(path: &Path, session: &Session) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        if !dir.exists() {
            std::fs::create_dir_all(dir)?;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    let tmp = path.with_extension("json.tmp");
    let data = serde_json::to_vec_pretty(session).map_err(std::io::Error::other)?;
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(&data)?;
        f.sync_all()?;
    }
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    std::fs::rename(&tmp, path)
}

/// Delete the cache only while it still holds `token`, so a newer login is never thrown away.
pub fn discard(path: &Path, grafana_url: &str, token: &str) {
    if load(path, grafana_url).is_some_and(|s| s.session_cookie == token) {
        if let Err(e) = std::fs::remove_file(path) {
            tracing::warn!(path = %path.display(), error = %e, "could not delete the dead session");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cookie(name: &str, value: &str) -> Cookie {
        Cookie {
            name: name.into(),
            value: value.into(),
        }
    }

    #[test]
    fn expiry_prefers_grafana_cookie_with_margin() {
        let now = Utc::now();
        let at = now.timestamp() + 3600;
        let got = expiry(
            &[cookie(EXPIRY_COOKIE, &at.to_string())],
            now,
            Duration::hours(23),
        );
        assert_eq!(got.timestamp(), at - 30);
    }

    #[test]
    fn expiry_falls_back_when_missing_or_past() {
        let now = Utc::now();
        assert_eq!(
            expiry(&[], now, Duration::hours(23)),
            now + Duration::hours(23)
        );
        let past = (now.timestamp() - 60).to_string();
        assert_eq!(
            expiry(&[cookie(EXPIRY_COOKIE, &past)], now, Duration::minutes(10)),
            now + Duration::minutes(10)
        );
        assert_eq!(
            expiry(&[cookie(EXPIRY_COOKIE, "junk")], now, Duration::minutes(10)),
            now + Duration::minutes(10)
        );
    }

    #[test]
    fn save_load_roundtrip_is_private() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub/session.json");
        let s = Session::new(
            "https://g.example.com/",
            "tok".into(),
            vec![cookie("sso_session", "x")],
            Duration::hours(1),
            "login",
        );
        save(&path, &s).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let back = load(&path, "https://g.example.com").unwrap();
        assert_eq!(back.session_cookie, "tok");
        assert_eq!(back.cookie_header(), "grafana_session=tok; sso_session=x");
        assert!(load(&path, "https://other.example.com").is_none());
    }

    #[test]
    fn reads_the_existing_cache_format() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("session.json");
        std::fs::write(
            &path,
            r#"{"grafana_url":"https://g.example.com","session_cookie":"abc","extra_session_cookies":[{"name":"grafana_session_expiry","value":"1"}],"cached_at":"2026-12-12T22:08:20.960374+01:00","expires_at":"2026-12-12T21:33:17Z","updated_by":"mcp-server"}"#,
        )
        .unwrap();
        let s = load(&path, "https://g.example.com").unwrap();
        assert_eq!(s.session_cookie, "abc");
        assert_eq!(s.cached_at.to_rfc3339(), "2026-12-12T21:08:20.960374+00:00");
    }

    #[test]
    fn discard_keeps_a_newer_session() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("session.json");
        save(
            &path,
            &Session::new(
                "https://g.example.com",
                "new".into(),
                vec![],
                Duration::hours(1),
                "login",
            ),
        )
        .unwrap();
        discard(&path, "https://g.example.com", "old");
        assert!(path.exists());
        discard(&path, "https://g.example.com", "new");
        assert!(!path.exists());
    }

    #[test]
    fn set_extra_reports_changes() {
        let mut s = Session::new(
            "https://g.example.com",
            "t".into(),
            vec![],
            Duration::hours(1),
            "login",
        );
        assert!(s.set_extra("grafana-session", "d"));
        assert!(!s.set_extra("grafana-session", "d"));
        assert!(s.set_extra("grafana-session", "e"));
        assert_eq!(s.extra_session_cookies.len(), 1);
    }
}
