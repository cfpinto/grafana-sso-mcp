use std::io::Write;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{ExitCode, Stdio};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};

use grafana_sso_mcp::config::{APP, Config, Dirs, Vars};
use grafana_sso_mcp::login::{LoginOptions, browser_login};
use grafana_sso_mcp::proxy::{LoginFn, Proxy, new_secret};
use grafana_sso_mcp::session;

/// The official Grafana MCP server, signed in with your own SSO login.
#[derive(Parser)]
#[command(name = APP, version)]
struct Cli {
    #[command(subcommand)]
    command: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Start the server in the background (restarts it when this binary is newer).
    Up,
    /// Stop the server.
    Down,
    /// Show the server and a live check of the Grafana session (default).
    Status,
    /// Print the flags given to mcp-grafana.
    Flags,
    /// Run the server in the foreground (what `up` starts).
    Serve,
    /// Open the SSO login window now and save the session.
    Login,
    /// Delete the saved Grafana session.
    Logout,
}

/// Names from before the project was renamed; `up` migrates from them once.
const LEGACY: &str = "mcp-grafana-chromeauth";

fn main() -> ExitCode {
    let cli = Cli::parse();
    let command = cli.command.unwrap_or(Cmd::Status);
    if matches!(command, Cmd::Up) {
        migrate_legacy_config();
    }
    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    match rt.block_on(run(command)) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("{e:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(command: Cmd) -> Result<ExitCode> {
    let cfg = Config::load()?;
    std::fs::create_dir_all(&cfg.state_dir).ok();
    match command {
        Cmd::Up => up(&cfg).await,
        Cmd::Down => {
            stop_proc(&cfg.pid_file()).await.ok();
            stop_legacy(&cfg).await.ok();
            println!("down");
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Status => status(&cfg).await,
        Cmd::Flags => {
            for f in cfg.upstream_flags() {
                println!("{f}");
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Serve => serve(&cfg).await,
        Cmd::Login => {
            let url = require_url(&cfg)?;
            let s = browser_login(&login_options(&cfg, &url)).await?;
            session::save(&cfg.cache, &s).context("saving the session")?;
            println!("logged in; session saved to {}", cfg.cache.display());
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Logout => {
            match std::fs::remove_file(&cfg.cache) {
                Ok(()) => println!("session deleted"),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => println!("no session"),
                Err(e) => return Err(e).context("deleting the session"),
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn require_url(cfg: &Config) -> Result<String> {
    cfg.grafana_url.clone().with_context(|| {
        format!("GRAFANA_URL is not set — put it in {} (e.g. GRAFANA_URL=https://grafana.example.com) or export it", cfg.env_file.display())
    })
}

fn login_options(cfg: &Config, url: &str) -> LoginOptions {
    LoginOptions {
        grafana_url: url.to_string(),
        login_path: cfg.login_path.clone(),
        browser: cfg.browser.clone(),
    }
}

// ---------- serve ----------

async fn serve(cfg: &Config) -> Result<ExitCode> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("RUST_LOG")
                .unwrap_or_else(|_| "info".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    let url = require_url(cfg)?;
    if !cfg.upstream_bin.is_file() {
        bail!(
            "missing {} — install the official mcp-grafana (see README)",
            cfg.upstream_bin.display()
        );
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .context("binding the auth proxy")?;
    let origin = format!("http://{}", listener.local_addr()?);
    let secret = new_secret();
    let opts = login_options(cfg, &url);
    let login: LoginFn = Arc::new(move || {
        let opts = opts.clone();
        Box::pin(async move { browser_login(&opts).await })
    });
    let proxy = Proxy::new(&url, &origin, cfg.cache.clone(), secret.clone(), login)?;
    tokio::spawn(proxy.serve(listener));
    tracing::info!(grafana = %url, "auth proxy ready");

    let mut child = tokio::process::Command::new(&cfg.upstream_bin)
        .args([
            "-t",
            "streamable-http",
            "--address",
            &format!("127.0.0.1:{}", cfg.port),
        ])
        .args([
            "--healthz-address",
            &format!("127.0.0.1:{}", cfg.healthz_port),
        ])
        .args(cfg.upstream_flags())
        .env("GRAFANA_URL", &origin)
        .env("GRAFANA_SERVICE_ACCOUNT_TOKEN", &secret)
        .env_remove("GRAFANA_SERVICE_ACCOUNT_TOKEN_FILE")
        .env_remove("GRAFANA_API_KEY")
        .env_remove("GRAFANA_USERNAME")
        .env_remove("GRAFANA_PASSWORD")
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("starting {}", cfg.upstream_bin.display()))?;
    let child_pid = child.id();

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        status = child.wait() => {
            let status = status?;
            tracing::error!(%status, "mcp-grafana exited");
            Ok(ExitCode::from(status.code().unwrap_or(1).clamp(1, 255) as u8))
        }
        _ = term.recv() => { stop_child(&mut child, child_pid).await; Ok(ExitCode::SUCCESS) }
        _ = tokio::signal::ctrl_c() => { stop_child(&mut child, child_pid).await; Ok(ExitCode::SUCCESS) }
    }
}

async fn stop_child(child: &mut tokio::process::Child, pid: Option<u32>) {
    if let Some(pid) = pid {
        unsafe { libc::kill(pid as i32, libc::SIGTERM) };
    }
    if tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .is_err()
    {
        let _ = child.kill().await;
    }
}

// ---------- up / status ----------

async fn up(cfg: &Config) -> Result<ExitCode> {
    require_url(cfg)?;
    if !cfg.upstream_bin.is_file() {
        bail!(
            "missing {} — install the official mcp-grafana (see README), or set MCP_GRAFANA_UPSTREAM_BIN",
            cfg.upstream_bin.display()
        );
    }
    stop_legacy(cfg).await?; // an older server may hold the ports
    let pid_file = cfg.pid_file();
    if let Some(pid) = alive(&pid_file, &format!("{APP} serve")) {
        if exe_newer_than(&pid_file) {
            println!("binary is newer than the running server — restarting it");
            stop_proc(&pid_file).await?;
        } else if healthz(cfg).await {
            retire_profiles(cfg);
            println!("up (pid {pid})");
            return Ok(ExitCode::SUCCESS);
        } else {
            println!("server (pid {pid}) is not answering healthz — restarting it");
            stop_proc(&pid_file).await?;
        }
    } else if healthz(cfg).await {
        bail!(
            "refusing to start: :{} answers healthz but was not started by {APP}",
            cfg.healthz_port
        );
    }
    retire_profiles(cfg);

    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(cfg.log_file())?;
    let exe = std::env::current_exe()?;
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("serve")
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log);
    unsafe {
        // own session: closing the terminal does not stop the server
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let child = cmd.spawn().context("starting the server")?;
    std::fs::write(&pid_file, child.id().to_string())?;

    for _ in 0..10 {
        if healthz(cfg).await {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    if !healthz(cfg).await {
        bail!(
            "server did not answer healthz on :{} — see {}",
            cfg.healthz_port,
            cfg.log_file().display()
        );
    }
    println!(
        "up (pid {}) on http://127.0.0.1:{}/mcp",
        child.id(),
        cfg.port
    );
    if !session_usable(cfg).await {
        println!(
            "no usable Grafana session yet — the first Grafana tool call opens a browser window for SSO login"
        );
    }
    Ok(ExitCode::SUCCESS)
}

async fn status(cfg: &Config) -> Result<ExitCode> {
    if alive(&cfg.pid_file(), &format!("{APP} serve")).is_some() && healthz(cfg).await {
        println!("server UP   (:{}, healthz :{})", cfg.port, cfg.healthz_port);
    } else {
        println!("server DOWN");
    }
    let upstream = std::process::Command::new(&cfg.upstream_bin)
        .arg("--version")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "not installed".into());
    println!(
        "version     {APP} {}, mcp-grafana {upstream}",
        env!("CARGO_PKG_VERSION")
    );
    match &cfg.grafana_url {
        None => println!("session     unknown (GRAFANA_URL unset)"),
        Some(url) if session_usable(cfg).await => {
            println!("session     USABLE (ping {url}/api/user 200)")
        }
        Some(_) if cfg.cache.exists() => println!(
            "session     NOT ACCEPTED — due for rotation (the next tool call renews it) or ended (the next tool call opens the SSO login window)"
        ),
        Some(_) => println!(
            "session     none — the first Grafana tool call opens a browser window for SSO login"
        ),
    }
    Ok(ExitCode::SUCCESS)
}

/// A live check, not the cached timestamp: GET /api/user with the saved cookies answers 200.
async fn session_usable(cfg: &Config) -> bool {
    let Some(url) = &cfg.grafana_url else {
        return false;
    };
    let Some(s) = session::load(&cfg.cache, url) else {
        return false;
    };
    let Ok(client) = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
    else {
        return false;
    };
    client
        .get(format!("{url}/api/user"))
        .header(reqwest::header::COOKIE, s.cookie_header())
        .send()
        .await
        .is_ok_and(|r| r.status() == reqwest::StatusCode::OK)
}

async fn healthz(cfg: &Config) -> bool {
    let Ok(client) = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
    else {
        return false;
    };
    client
        .get(format!("http://127.0.0.1:{}/healthz", cfg.healthz_port))
        .send()
        .await
        .is_ok_and(|r| r.status() == reqwest::StatusCode::OK)
}

// ---------- processes ----------

/// The pid in `pid_file` when that process still runs a command containing `pattern`.
fn alive(pid_file: &Path, pattern: &str) -> Option<i32> {
    let pid: i32 = std::fs::read_to_string(pid_file)
        .ok()?
        .trim()
        .parse()
        .ok()?;
    let out = std::process::Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "command="])
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout)
        .contains(pattern)
        .then_some(pid)
}

fn exe_newer_than(file: &Path) -> bool {
    let exe = std::env::current_exe()
        .ok()
        .and_then(|e| e.metadata().ok())
        .and_then(|m| m.modified().ok());
    let pid = file.metadata().ok().and_then(|m| m.modified().ok());
    matches!((exe, pid), (Some(e), Some(p)) if e > p)
}

/// SIGTERM the pid in `pid_file` and wait up to 10 s; an error if it survives.
async fn stop_proc(pid_file: &Path) -> Result<()> {
    let Some(pid) = std::fs::read_to_string(pid_file)
        .ok()
        .and_then(|s| s.trim().parse::<i32>().ok())
    else {
        let _ = std::fs::remove_file(pid_file);
        return Ok(());
    };
    unsafe { libc::kill(pid, libc::SIGTERM) };
    for _ in 0..20 {
        if unsafe { libc::kill(pid, 0) } != 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    if unsafe { libc::kill(pid, 0) } == 0 {
        bail!("pid {pid} did not exit");
    }
    let _ = std::fs::remove_file(pid_file);
    Ok(())
}

/// Stop servers and keepers of older releases. A pid is only signalled while it still runs the
/// old command, so a reused pid is left alone.
async fn stop_legacy(cfg: &Config) -> Result<()> {
    // the Go build of this project ran `grafana-sso-mcp -t streamable-http` under the same pid file
    if alive(&cfg.pid_file(), "-t streamable-http").is_some()
        && alive(&cfg.pid_file(), &format!("{APP} serve")).is_none()
    {
        stop_proc(&cfg.pid_file()).await?;
    }
    let dirs = Dirs::from_env(&Vars::from_process());
    let old = dirs.state.join(LEGACY);
    if old.is_dir() {
        if alive(&old.join("keeper.pid"), "--chrome-auth-keeper").is_some() {
            stop_proc(&old.join("keeper.pid")).await?;
        }
        if alive(
            &old.join("server.pid"),
            &format!("{LEGACY} -t streamable-http"),
        )
        .is_some()
        {
            stop_proc(&old.join("server.pid")).await?;
        }
        let _ = std::fs::remove_dir_all(&old);
    }
    Ok(())
}

/// Delete persistent SSO browser profiles that older releases kept next to the session cache.
fn retire_profiles(cfg: &Config) {
    let dirs = Dirs::from_env(&Vars::from_process());
    let candidates: Vec<PathBuf> = [
        cfg.cache.parent().map(|p| p.join("browser-profile")),
        Some(dirs.config.join(LEGACY).join("browser-profile")),
    ]
    .into_iter()
    .flatten()
    .collect();
    for p in candidates {
        if p.is_dir() && std::fs::remove_dir_all(&p).is_ok() {
            println!("removed the old SSO browser profile ({})", p.display());
        }
    }
}

/// Move ~/.config/mcp-grafana-chromeauth to ~/.config/grafana-sso-mcp once (env + session).
fn migrate_legacy_config() {
    let vars = Vars::from_process();
    if vars.get("MCP_GRAFANA_ENV").is_some() {
        return;
    }
    let dirs = Dirs::from_env(&vars);
    let (old, new) = (dirs.config.join(LEGACY), dirs.config.join(APP));
    if old.is_dir() && !new.exists() && std::fs::rename(&old, &new).is_ok() {
        println!("moved {} to {}", old.display(), new.display());
        let _ = std::io::stdout().flush();
    }
}
