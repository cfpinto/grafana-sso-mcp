//! The auth proxy against a fake Grafana on loopback.
//!
//! Fake Grafana accepts the session tokens "live" and "rotated". The token "due" is valid but due
//! for rotation: it gets a bare 401 until POST /api/user/auth-tokens/rotate swaps it for "rotated".
//! Any other token is dead.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{any, get, post};
use chrono::Duration;
use grafana_sso_mcp::proxy::{LoginFn, Proxy};
use grafana_sso_mcp::session::{self, Session};

const SECRET: &str = "s3cret";

fn token(h: &HeaderMap) -> String {
    h.get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|c| {
            c.split("; ")
                .find_map(|p| p.strip_prefix("grafana_session="))
        })
        .unwrap_or("")
        .to_string()
}

fn accepted(t: &str) -> bool {
    t == "live" || t == "rotated"
}

#[derive(Default)]
struct Hits {
    rotate: AtomicUsize,
    search: AtomicUsize,
}

async fn fake_grafana(hits: Arc<Hits>) -> String {
    let h1 = hits.clone();
    let h2 = hits.clone();
    let app = Router::new()
        .route(
            "/api/user",
            get(|h: HeaderMap| async move {
                if accepted(&token(&h)) {
                    StatusCode::OK
                } else {
                    StatusCode::UNAUTHORIZED
                }
            }),
        )
        .route(
            "/api/user/auth-tokens/rotate",
            post(move |h: HeaderMap| {
                let hits = h1.clone();
                async move {
                    hits.rotate.fetch_add(1, Ordering::SeqCst);
                    if token(&h) == "due" {
                        let exp = (chrono::Utc::now().timestamp() + 600).to_string();
                        (
                            StatusCode::OK,
                            axum::response::AppendHeaders([
                                (
                                    header::SET_COOKIE,
                                    "grafana_session=rotated; Path=/; HttpOnly".to_string(),
                                ),
                                (
                                    header::SET_COOKIE,
                                    format!("grafana_session_expiry={exp}; Path=/"),
                                ),
                            ]),
                        )
                            .into_response()
                    } else {
                        StatusCode::UNAUTHORIZED.into_response()
                    }
                }
            }),
        )
        .route(
            "/api/search",
            get(move |h: HeaderMap| {
                let hits = h2.clone();
                async move {
                    hits.search.fetch_add(1, Ordering::SeqCst);
                    if accepted(&token(&h)) {
                        (StatusCode::OK, "[]").into_response()
                    } else {
                        StatusCode::UNAUTHORIZED.into_response()
                    }
                }
            }),
        )
        // Like Grafana's alert rule provisioning: a due token gets 403 on a write, not 401.
        .route(
            "/api/v1/provisioning/alert-rules",
            post(|h: HeaderMap| async move {
                match token(&h).as_str() {
                    t if accepted(t) => StatusCode::CREATED,
                    "due" => StatusCode::FORBIDDEN,
                    _ => StatusCode::UNAUTHORIZED,
                }
            }),
        )
        .route(
            "/api/datasources/proxy/1/q",
            get(|| async { (StatusCode::UNAUTHORIZED, "datasource says no") }),
        )
        .route(
            "/api/decoy",
            get(|| async {
                (
                    StatusCode::OK,
                    [(header::SET_COOKIE, "grafana-session=decoy; Path=/")],
                    "ok",
                )
            }),
        )
        .route(
            "/sso-redirect",
            get(|| async {
                (
                    StatusCode::FOUND,
                    [(
                        header::LOCATION,
                        "https://idp.example.com/authorize?state=x",
                    )],
                )
            }),
        )
        .route(
            "/same-site-redirect",
            get(|| async {
                (
                    StatusCode::MOVED_PERMANENTLY,
                    [(header::LOCATION, "/d/abc/")],
                )
            }),
        )
        .route(
            "/api/echo",
            any(|h: HeaderMap, body: String| async move {
                let auth = h
                    .get(header::AUTHORIZATION)
                    .map(|v| v.to_str().unwrap().to_string())
                    .unwrap_or_default();
                let cookie = h
                    .get(header::COOKIE)
                    .map(|v| v.to_str().unwrap().to_string())
                    .unwrap_or_default();
                (
                    StatusCode::OK,
                    [(header::SET_COOKIE, "grafana_session=live; Path=/")],
                    format!("auth=[{auth}] cookie=[{cookie}] body=[{body}]"),
                )
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

struct Setup {
    proxy: String,
    grafana: String,
    cache: PathBuf,
    logins: Arc<AtomicUsize>,
    hits: Arc<Hits>,
    _dir: tempfile::TempDir,
}

/// `cached`: token saved before the test (None: no session). `login_token`: what a login returns
/// (None: the login fails).
async fn setup(cached: Option<&str>, login_token: Option<&'static str>) -> Setup {
    let hits = Arc::new(Hits::default());
    let grafana = fake_grafana(hits.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().join("session.json");
    if let Some(t) = cached {
        session::save(
            &cache,
            &Session::new(&grafana, t.into(), vec![], Duration::hours(1), "login"),
        )
        .unwrap();
    }
    let logins = Arc::new(AtomicUsize::new(0));
    let (l, g) = (logins.clone(), grafana.clone());
    let login: LoginFn = Arc::new(move || {
        let (l, g) = (l.clone(), g.clone());
        Box::pin(async move {
            l.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            match login_token {
                Some(t) => Ok(Session::new(
                    &g,
                    t.into(),
                    vec![],
                    Duration::hours(23),
                    "login",
                )),
                None => anyhow::bail!("the SSO login window was closed before the login finished"),
            }
        })
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = format!("http://{}", listener.local_addr().unwrap());
    let p = Proxy::new(&grafana, &proxy, cache.clone(), SECRET.into(), login).unwrap();
    tokio::spawn(p.serve(listener));
    Setup {
        proxy,
        grafana,
        cache,
        logins,
        hits,
        _dir: dir,
    }
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

async fn fetch(s: &Setup, path: &str) -> reqwest::Response {
    client()
        .get(format!("{}{}", s.proxy, path))
        .bearer_auth(SECRET)
        .send()
        .await
        .unwrap()
}

fn cached(s: &Setup) -> Option<String> {
    session::load(&s.cache, &s.grafana).map(|x| x.session_cookie)
}

#[tokio::test]
async fn rejects_requests_without_the_secret() {
    let s = setup(Some("live"), None).await;
    let none = client()
        .get(format!("{}/api/search", s.proxy))
        .send()
        .await
        .unwrap();
    let wrong = client()
        .get(format!("{}/api/search", s.proxy))
        .bearer_auth("nope")
        .send()
        .await
        .unwrap();
    assert_eq!(none.status(), 401);
    assert_eq!(wrong.status(), 401);
    assert_eq!(
        s.hits.search.load(Ordering::SeqCst),
        0,
        "Grafana must not be reached"
    );
}

#[tokio::test]
async fn swaps_the_secret_for_the_session_and_keeps_cookies_private() {
    let s = setup(Some("live"), None).await;
    let r = client()
        .post(format!("{}/api/echo?x=1", s.proxy))
        .bearer_auth(SECRET)
        .header("cookie", "evil=1")
        .body("hello")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert!(
        r.headers().get(header::SET_COOKIE).is_none(),
        "Set-Cookie must not reach the client"
    );
    let body = r.text().await.unwrap();
    assert_eq!(body, "auth=[] cookie=[grafana_session=live] body=[hello]");
}

#[tokio::test]
async fn first_request_logs_in_once_for_concurrent_callers() {
    let s = setup(None, Some("live")).await;
    let (a, b, c) = tokio::join!(
        fetch(&s, "/api/search"),
        fetch(&s, "/api/search"),
        fetch(&s, "/api/search")
    );
    assert_eq!(
        (a.status(), b.status(), c.status()),
        (StatusCode::OK, StatusCode::OK, StatusCode::OK)
    );
    assert_eq!(s.logins.load(Ordering::SeqCst), 1);
    assert_eq!(cached(&s).as_deref(), Some("live"));
    let mode = std::os::unix::fs::PermissionsExt::mode(
        &std::fs::metadata(&s.cache).unwrap().permissions(),
    ) & 0o777;
    assert_eq!(mode, 0o600);
}

#[tokio::test]
async fn failed_login_errors_and_the_next_request_tries_again() {
    let s = setup(None, None).await;
    for _ in 0..2 {
        let r = fetch(&s, "/api/search").await;
        assert_eq!(r.status(), 401);
        assert!(
            r.text()
                .await
                .unwrap()
                .contains("SSO login failed: the SSO login window was closed")
        );
    }
    assert_eq!(s.logins.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn bare_401_renews_via_rotate_and_retries() {
    let s = setup(Some("due"), None).await;
    let r = fetch(&s, "/api/search").await;
    assert_eq!(r.status(), 200);
    assert_eq!(s.hits.rotate.load(Ordering::SeqCst), 1);
    assert_eq!(cached(&s).as_deref(), Some("rotated"));
    let saved = session::load(&s.cache, &s.grafana).unwrap();
    assert!(
        saved
            .extra_session_cookies
            .iter()
            .any(|c| c.name == "grafana_session_expiry")
    );
    assert_eq!(s.logins.load(Ordering::SeqCst), 0, "renewal is not a login");
}

#[tokio::test]
async fn concurrent_bare_401s_rotate_once() {
    let s = setup(Some("due"), None).await;
    let (a, b) = tokio::join!(fetch(&s, "/api/search"), fetch(&s, "/api/search"));
    assert_eq!((a.status(), b.status()), (StatusCode::OK, StatusCode::OK));
    assert_eq!(s.hits.rotate.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn dead_session_fails_clearly_then_the_next_request_logs_in() {
    let s = setup(Some("dead"), Some("live")).await;
    let r = fetch(&s, "/api/search").await;
    assert_eq!(r.status(), 401);
    let msg = r.text().await.unwrap();
    assert!(msg.contains("session expired or was revoked"), "{msg}");
    assert!(
        msg.contains("next Grafana request opens a browser window"),
        "{msg}"
    );
    assert_eq!(
        s.logins.load(Ordering::SeqCst),
        0,
        "never re-login inside the failing request"
    );
    assert!(!s.cache.exists(), "the dead session is deleted");

    let r = fetch(&s, "/api/search").await;
    assert_eq!(r.status(), 200);
    assert_eq!(s.logins.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn datasource_401_with_a_live_session_passes_through() {
    let s = setup(Some("live"), None).await;
    let r = fetch(&s, "/api/datasources/proxy/1/q").await;
    assert_eq!(r.status(), 401);
    assert_eq!(r.text().await.unwrap(), "datasource says no");
    assert_eq!(cached(&s).as_deref(), Some("live"));
}

#[tokio::test]
async fn redirect_to_the_idp_is_a_dead_session() {
    let s = setup(Some("dead"), None).await;
    let r = fetch(&s, "/sso-redirect").await;
    assert_eq!(r.status(), 401);
    assert!(
        r.text()
            .await
            .unwrap()
            .contains("session expired or was revoked")
    );
    assert!(!s.cache.exists());
}

#[tokio::test]
async fn same_site_redirects_point_back_at_the_proxy() {
    let s = setup(Some("live"), None).await;
    let r = fetch(&s, "/same-site-redirect").await;
    assert_eq!(r.status(), 301);
    assert_eq!(r.headers()[header::LOCATION], "/d/abc/");
}

#[tokio::test]
async fn decoy_cookie_is_kept_under_its_own_name() {
    let s = setup(Some("live"), None).await;
    assert_eq!(fetch(&s, "/api/decoy").await.status(), 200);
    let saved = session::load(&s.cache, &s.grafana).unwrap();
    assert_eq!(saved.session_cookie, "live");
    assert!(
        saved
            .extra_session_cookies
            .iter()
            .any(|c| c.name == "grafana-session" && c.value == "decoy")
    );
}

#[tokio::test]
async fn adopts_a_session_saved_by_another_process() {
    let s = setup(Some("live"), None).await;
    assert_eq!(fetch(&s, "/api/search").await.status(), 200);
    session::save(
        &s.cache,
        &Session::new(
            &s.grafana,
            "rotated".into(),
            vec![],
            Duration::hours(1),
            "login",
        ),
    )
    .unwrap();
    let r = client()
        .post(format!("{}/api/echo", s.proxy))
        .bearer_auth(SECRET)
        .send()
        .await
        .unwrap();
    assert!(
        r.text()
            .await
            .unwrap()
            .contains("cookie=[grafana_session=rotated]")
    );
}

#[tokio::test]
async fn login_redirect_detection() {
    let s = setup(Some("live"), None).await;
    let p = Proxy::new(
        "https://g.example.com/grafana",
        &s.proxy,
        s.cache.clone(),
        SECRET.into(),
        Arc::new(|| Box::pin(async { anyhow::bail!("x") })),
    )
    .unwrap();
    let case = |status: u16, loc: &str| {
        let mut h = reqwest::header::HeaderMap::new();
        if !loc.is_empty() {
            h.insert(header::LOCATION, loc.parse().unwrap());
        }
        p.is_login_redirect(StatusCode::from_u16(status).unwrap(), &h)
    };
    assert!(!case(200, ""));
    assert!(case(302, "https://idp.example.com/authorize"));
    assert!(case(302, "https://g.example.com/grafana/login"));
    assert!(case(302, "/grafana/login/generic_oauth"));
    assert!(case(302, "https://g.example.com/oauth2/start?rd=/"));
    assert!(case(302, "https://g.example.com/grafana/oauth2/start"));
    assert!(!case(301, "https://g.example.com/grafana/d/abc/"));
    assert!(!case(302, ""));
}

#[tokio::test]
async fn due_token_is_renewed_before_a_write() {
    let s = setup(Some("due"), None).await;
    let mut saved = session::load(&s.cache, &s.grafana).unwrap();
    saved.expires_at = chrono::Utc::now() - Duration::minutes(1);
    session::save(&s.cache, &saved).unwrap();
    let r = client()
        .post(format!("{}/api/v1/provisioning/alert-rules", s.proxy))
        .bearer_auth(SECRET)
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    assert_eq!(s.hits.rotate.load(Ordering::SeqCst), 1);
    assert_eq!(cached(&s).as_deref(), Some("rotated"));
}

#[tokio::test]
async fn fresh_token_is_not_renewed() {
    let s = setup(Some("live"), None).await;
    assert_eq!(fetch(&s, "/api/search").await.status(), 200);
    assert_eq!(s.hits.rotate.load(Ordering::SeqCst), 0);
}
