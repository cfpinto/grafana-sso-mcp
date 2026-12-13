//! Loopback auth proxy in front of Grafana.
//!
//! The official mcp-grafana server talks to this proxy as if it were Grafana. The proxy:
//! - accepts only requests that carry the per-run secret (given to mcp-grafana as its token);
//! - swaps that secret for the user's Grafana session cookies;
//! - starts a visible browser login when no session exists;
//! - renews the session through Grafana's rotate endpoint (renewal, never a new login);
//! - on a session Grafana no longer accepts, deletes it and fails the request with a clear
//!   message, so the next request starts a new login. Nothing ever logs in in the background.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use anyhow::Result;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use futures::future::BoxFuture;
use url::Url;

use crate::session::{self, EXPIRY_COOKIE, SESSION_COOKIE, Session};

/// The decoy cookie some 401 answers set; stored under its own name, never as the session.
const DECOY_COOKIE: &str = "grafana-session";
const MAX_BODY: usize = 256 << 20;

pub type LoginFn = Arc<dyn Fn() -> BoxFuture<'static, Result<Session>> + Send + Sync>;

pub struct Proxy {
    grafana_url: String,
    base: Url,
    origin: String,
    cache: PathBuf,
    secret: String,
    client: reqwest::Client,
    login: LoginFn,
    login_lock: tokio::sync::Mutex<()>,
    rotate_lock: tokio::sync::Mutex<()>,
    session: Mutex<Option<Session>>,
}

impl Proxy {
    /// `origin` is this proxy's own base URL (for rewriting redirects back to it).
    pub fn new(
        grafana_url: &str,
        origin: &str,
        cache: PathBuf,
        secret: String,
        login: LoginFn,
    ) -> Result<Arc<Proxy>> {
        let grafana_url = grafana_url.trim_end_matches('/').to_string();
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(300))
            .build()?;
        Ok(Arc::new(Proxy {
            base: Url::parse(&grafana_url)?,
            grafana_url,
            origin: origin.trim_end_matches('/').to_string(),
            cache,
            secret,
            client,
            login,
            login_lock: tokio::sync::Mutex::new(()),
            rotate_lock: tokio::sync::Mutex::new(()),
            session: Mutex::new(None),
        }))
    }

    pub fn router(self: &Arc<Self>) -> axum::Router {
        axum::Router::new()
            .fallback(handle)
            .with_state(self.clone())
    }

    /// Serve on an already bound loopback listener until the process ends.
    pub async fn serve(self: Arc<Self>, listener: tokio::net::TcpListener) -> Result<()> {
        axum::serve(listener, self.router()).await?;
        Ok(())
    }

    fn current(&self) -> Option<Session> {
        self.session.lock().unwrap().clone()
    }

    fn store(&self, s: Session) {
        if let Err(e) = session::save(&self.cache, &s) {
            tracing::warn!(error = %e, "could not save the Grafana session");
        }
        *self.session.lock().unwrap() = Some(s);
    }

    /// The cache file wins over memory, so a login or renewal by another process is adopted.
    fn reload(&self) -> Option<Session> {
        let mut mem = self.session.lock().unwrap();
        match session::load(&self.cache, &self.grafana_url) {
            Some(disk) => {
                if mem.as_ref().map(|m| &m.session_cookie) != Some(&disk.session_cookie) {
                    *mem = Some(disk);
                }
            }
            None => *mem = None,
        }
        mem.clone()
    }

    /// A usable session, opening the login window when none exists. Concurrent requests share
    /// one window: the second waits on the lock and then finds the saved session.
    async fn ensure_session(&self) -> Result<Session, String> {
        if let Some(s) = self.reload() {
            return Ok(s);
        }
        let _guard = self.login_lock.lock().await;
        if let Some(s) = self.reload() {
            return Ok(s);
        }
        tracing::info!(url = %self.grafana_url, "no Grafana session; opening the SSO login window");
        match (self.login)().await {
            Ok(s) => {
                self.store(s.clone());
                Ok(s)
            }
            Err(e) => Err(format!("grafana-sso-mcp: SSO login failed: {e:#}")),
        }
    }

    async fn send(
        &self,
        method: &Method,
        path_query: &str,
        headers: &HeaderMap,
        body: &Bytes,
        s: &Session,
    ) -> reqwest::Result<reqwest::Response> {
        let url = format!("{}{}", self.grafana_url, path_query);
        let mut out = reqwest::header::HeaderMap::new();
        for (name, value) in headers {
            if !is_hop_by_hop(name)
                && !matches!(
                    name.as_str(),
                    "host" | "authorization" | "cookie" | "content-length"
                )
            {
                out.append(name.clone(), value.clone());
            }
        }
        if let Ok(v) = HeaderValue::from_str(&s.cookie_header()) {
            out.insert(header::COOKIE, v);
        }
        self.client
            .request(method.clone(), url)
            .headers(out)
            .body(body.clone())
            .send()
            .await
    }

    /// Renew via POST /api/user/auth-tokens/rotate. True when the session now differs from `s`
    /// (renewed here, or already replaced by a concurrent request).
    async fn rotate(&self, s: &Session) -> bool {
        let _guard = self.rotate_lock.lock().await;
        match self.current() {
            Some(cur) if cur.session_cookie != s.session_cookie => return true,
            None => return false,
            _ => {}
        }
        let url = format!("{}/api/user/auth-tokens/rotate", self.grafana_url);
        let resp = match self
            .client
            .post(url)
            .header(header::COOKIE, s.cookie_header())
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %e, "session rotate request failed");
                return false;
            }
        };
        let token = set_cookie(resp.headers(), SESSION_COOKIE);
        match token {
            Some(t) if resp.status() == StatusCode::OK && t != s.session_cookie => {
                let mut renewed = s.clone();
                renewed.renew(
                    &t,
                    set_cookie(resp.headers(), EXPIRY_COOKIE).as_deref(),
                    "mcp-server",
                );
                tracing::info!(expires_at = %renewed.expires_at, "Grafana session renewed via the rotate endpoint");
                self.store(renewed);
                true
            }
            _ => {
                tracing::info!(status = %resp.status(), "rotate endpoint issued no new token");
                false
            }
        }
    }

    /// GET /api/user with `s`: a 401 or a redirect means Grafana no longer accepts the session.
    /// Network errors and other answers count as alive, because a new login would not fix them.
    async fn is_dead(&self, s: &Session) -> bool {
        let url = format!("{}/api/user", self.grafana_url);
        match self
            .client
            .get(url)
            .header(header::COOKIE, s.cookie_header())
            .send()
            .await
        {
            Ok(r) => r.status() == StatusCode::UNAUTHORIZED || r.status().is_redirection(),
            Err(_) => false,
        }
    }

    /// Track cookies Grafana set on a normal answer: a new session token, or the decoy.
    fn absorb_cookies(&self, resp: &reqwest::Response, s: &Session) -> bool {
        if let Some(t) =
            set_cookie(resp.headers(), SESSION_COOKIE).filter(|t| *t != s.session_cookie)
        {
            let mut renewed = self.current().unwrap_or_else(|| s.clone());
            renewed.renew(
                &t,
                set_cookie(resp.headers(), EXPIRY_COOKIE).as_deref(),
                "mcp-server",
            );
            tracing::info!("Grafana renewed the session in a response");
            self.store(renewed);
            return true;
        }
        if let Some(d) = set_cookie(resp.headers(), DECOY_COOKIE) {
            if let Some(mut cur) = self.current() {
                if cur.set_extra(DECOY_COOKIE, &d) {
                    self.store(cur);
                }
            }
        }
        false
    }

    /// Redirects to the identity provider, to Grafana's `/login`, or to an oauth2-proxy route.
    pub fn is_login_redirect(
        &self,
        status: StatusCode,
        headers: &reqwest::header::HeaderMap,
    ) -> bool {
        if !status.is_redirection() {
            return false;
        }
        let Some(loc) = headers.get(header::LOCATION).and_then(|v| v.to_str().ok()) else {
            return false;
        };
        let Ok(target) = self.base.join(loc) else {
            return false;
        };
        if target.host_str().map(str::to_ascii_lowercase)
            != self.base.host_str().map(str::to_ascii_lowercase)
        {
            return true;
        }
        let path = target.path();
        let rel = path
            .strip_prefix(self.base.path().trim_end_matches('/'))
            .unwrap_or(path);
        rel == "/login" || rel.starts_with("/login/") || rel.starts_with("/oauth2/")
    }

    async fn forward(&self, req: Request) -> Response {
        if !self.authorized(req.headers()) {
            return message(
                StatusCode::UNAUTHORIZED,
                "grafana-sso-mcp: missing or wrong proxy token",
            );
        }
        let (parts, body) = req.into_parts();
        let body = match axum::body::to_bytes(body, MAX_BODY).await {
            Ok(b) => b,
            Err(_) => {
                return message(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "grafana-sso-mcp: request body too large",
                );
            }
        };
        let path_query = parts
            .uri
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/")
            .to_string();

        let mut s = match self.ensure_session().await {
            Ok(s) => s,
            Err(m) => return message(StatusCode::UNAUTHORIZED, &m),
        };
        // Renew a token that is due before using it. Grafana answers some writes (alert rule
        // provisioning) with a 403, not a 401, when the token is due, so the 401 path below
        // would never see them.
        if chrono::Utc::now() >= s.expires_at && self.rotate(&s).await {
            if let Some(cur) = self.current() {
                s = cur;
            }
        }
        let mut resp = match self
            .send(&parts.method, &path_query, &parts.headers, &body, &s)
            .await
        {
            Ok(r) => r,
            Err(e) => {
                return message(
                    StatusCode::BAD_GATEWAY,
                    &format!("grafana-sso-mcp: Grafana request failed: {e}"),
                );
            }
        };

        let unauthorized = resp.status() == StatusCode::UNAUTHORIZED;
        let renewed_in_response = self.absorb_cookies(&resp, &s);
        // A token due for rotation gets a bare 401: renew it, then retry once.
        if unauthorized && (renewed_in_response || self.rotate(&s).await) {
            if let Some(cur) = self.current() {
                if let Ok(retry) = self
                    .send(&parts.method, &path_query, &parts.headers, &body, &cur)
                    .await
                {
                    self.absorb_cookies(&retry, &cur);
                    resp = retry;
                }
            }
        }

        if resp.status() == StatusCode::UNAUTHORIZED
            || self.is_login_redirect(resp.status(), resp.headers())
        {
            if let Some(cur) = self.current() {
                if self.is_dead(&cur).await {
                    self.discard(&cur);
                    return message(
                        StatusCode::UNAUTHORIZED,
                        &format!(
                            "Grafana SSO session expired or was revoked for {}: the next Grafana request opens a browser window for a new SSO login",
                            self.grafana_url
                        ),
                    );
                }
            }
        }
        self.respond(resp, &parts.method, parts.uri.path(), &parts.headers)
            .await
    }

    fn discard(&self, dead: &Session) {
        tracing::warn!(url = %self.grafana_url, "Grafana rejected the session; a new SSO login is needed");
        {
            let mut mem = self.session.lock().unwrap();
            if mem
                .as_ref()
                .is_some_and(|m| m.session_cookie == dead.session_cookie)
            {
                *mem = None;
            }
        }
        session::discard(&self.cache, &self.grafana_url, &dead.session_cookie);
    }

    fn authorized(&self, headers: &HeaderMap) -> bool {
        let want = format!("Bearer {}", self.secret);
        headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|got| constant_time_eq(got.as_bytes(), want.as_bytes()))
    }

    async fn respond(
        &self,
        resp: reqwest::Response,
        method: &Method,
        path: &str,
        req_headers: &HeaderMap,
    ) -> Response {
        let status = resp.status();
        let mut out = Response::builder().status(status);
        for (name, value) in resp.headers() {
            if is_hop_by_hop(name) || name == header::SET_COOKIE {
                continue; // session cookies stay in the proxy
            }
            if name == header::LOCATION {
                if let Some(v) = value
                    .to_str()
                    .ok()
                    .and_then(|l| l.strip_prefix(&self.grafana_url))
                {
                    if let Ok(hv) = HeaderValue::from_str(&format!("{}{}", self.origin, v)) {
                        out = out.header(name, hv);
                        continue;
                    }
                }
            }
            out = out.header(name, value);
        }
        let body = if status.is_client_error() || status.is_server_error() {
            // Error answers are small: read them so the log shows what Grafana said.
            let bytes = resp.bytes().await.unwrap_or_default();
            let names: Vec<&str> = req_headers.keys().map(|k| k.as_str()).collect();
            tracing::warn!(
                %method,
                path,
                status = status.as_u16(),
                body = %String::from_utf8_lossy(&bytes[..bytes.len().min(300)]),
                request_headers = ?names,
                "Grafana answered with an error"
            );
            Body::from(bytes)
        } else {
            Body::from_stream(resp.bytes_stream())
        };
        out.body(body)
            .unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response())
    }
}

async fn handle(State(p): State<Arc<Proxy>>, req: Request) -> Response {
    p.forward(req).await
}

/// A Grafana-shaped error body, so clients show the message.
fn message(status: StatusCode, msg: &str) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "application/json")],
        serde_json::json!({ "message": msg }).to_string(),
    )
        .into_response()
}

/// The value of cookie `name` from the response's Set-Cookie headers, if set and non-empty.
pub fn set_cookie(headers: &reqwest::header::HeaderMap, name: &str) -> Option<String> {
    headers.get_all(header::SET_COOKIE).iter().find_map(|v| {
        let pair = v.to_str().ok()?.split(';').next()?;
        let (n, val) = pair.split_once('=')?;
        (n.trim() == name && !val.trim().is_empty()).then(|| val.trim().to_string())
    })
}

fn is_hop_by_hop(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// A fresh random secret for one run.
pub fn new_secret() -> String {
    use rand::RngExt;
    let bytes: [u8; 32] = rand::rng().random();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
