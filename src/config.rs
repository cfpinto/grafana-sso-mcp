//! Settings: the process environment, overlaid by the env file (the file wins, as it did when a
//! shell script sourced it). An empty value counts as unset.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use anyhow::{Result, bail};

pub const APP: &str = "grafana-sso-mcp";
pub const DEFAULT_LOGIN_PATH: &str = "/login/generic_oauth";

#[derive(Debug, Clone)]
pub struct Config {
    pub env_file: PathBuf,
    pub grafana_url: Option<String>,
    pub port: u16,
    pub healthz_port: u16,
    pub cache: PathBuf,
    pub state_dir: PathBuf,
    pub upstream_bin: PathBuf,
    pub readonly: bool,
    pub write_tools: Option<String>,
    pub enable_query: bool,
    pub tool_config: Option<String>,
    pub guardrail_mode: String,
    pub selective_labels: bool,
    pub login_path: String,
    pub browser: Option<String>,
}

/// Directory helpers that honour XDG variables from the merged settings.
pub struct Dirs {
    pub home: PathBuf,
    pub config: PathBuf,
    pub state: PathBuf,
}

impl Dirs {
    pub fn from_env(vars: &Vars) -> Dirs {
        let home = PathBuf::from(vars.get("HOME").unwrap_or_else(|| ".".into()));
        let config = vars
            .get("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".config"));
        let state = vars
            .get("XDG_STATE_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".local/state"));
        Dirs {
            home,
            config,
            state,
        }
    }
}

/// Merged key/value settings.
#[derive(Debug, Clone, Default)]
pub struct Vars(HashMap<String, String>);

impl Vars {
    pub fn from_process() -> Vars {
        Vars(std::env::vars().collect())
    }

    pub fn get(&self, key: &str) -> Option<String> {
        self.0.get(key).filter(|v| !v.is_empty()).cloned()
    }

    pub fn set(&mut self, key: &str, value: &str) {
        self.0.insert(key.to_string(), value.to_string());
    }

    fn flag(&self, key: &str, default: bool) -> bool {
        match self.get(key) {
            Some(v) => v == "true",
            None => default,
        }
    }

    /// Overlay `KEY=value` lines from an env file. Supports `export`, comments, single or double
    /// quotes, and `~/`, `$HOME`, `${HOME}` (or any earlier key) in values.
    pub fn overlay_file(&mut self, path: &Path) {
        let Ok(text) = std::fs::read_to_string(path) else {
            return;
        };
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let line = line.strip_prefix("export ").unwrap_or(line).trim_start();
            let Some((key, raw)) = line.split_once('=') else {
                continue;
            };
            let key = key.trim();
            if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                continue;
            }
            let value = self.parse_value(raw.trim());
            self.set(key, &value);
        }
    }

    fn parse_value(&self, raw: &str) -> String {
        if let Some(inner) = raw.strip_prefix('\'').and_then(|r| r.strip_suffix('\'')) {
            return inner.to_string();
        }
        let (unquoted, quoted) = match raw.strip_prefix('"').and_then(|r| r.strip_suffix('"')) {
            Some(inner) => (inner.to_string(), true),
            None => (
                raw.split(" #").next().unwrap_or("").trim_end().to_string(),
                false,
            ),
        };
        let mut v = unquoted;
        if !quoted {
            if let Some(rest) = v.strip_prefix("~/") {
                v = format!("{}/{}", self.get("HOME").unwrap_or_default(), rest);
            }
        }
        self.expand(&v)
    }

    fn expand(&self, s: &str) -> String {
        let mut out = String::new();
        let mut chars = s.chars().peekable();
        while let Some(c) = chars.next() {
            if c != '$' {
                out.push(c);
                continue;
            }
            let braced = chars.peek() == Some(&'{');
            if braced {
                chars.next();
            }
            let mut name = String::new();
            while let Some(&n) = chars.peek() {
                if n.is_ascii_alphanumeric() || n == '_' {
                    name.push(n);
                    chars.next();
                } else {
                    break;
                }
            }
            if braced && chars.peek() == Some(&'}') {
                chars.next();
            }
            if name.is_empty() {
                out.push('$');
            } else {
                out.push_str(&self.get(&name).unwrap_or_default());
            }
        }
        out
    }
}

impl Config {
    /// Settings from the process environment and the env file.
    pub fn load() -> Result<Config> {
        Config::from_vars(Vars::from_process())
    }

    pub fn env_file_path(vars: &Vars) -> PathBuf {
        match vars.get("MCP_GRAFANA_ENV") {
            Some(p) => PathBuf::from(p),
            None => Dirs::from_env(vars).config.join(APP).join("env"),
        }
    }

    pub fn from_vars(mut vars: Vars) -> Result<Config> {
        let env_file = Config::env_file_path(&vars);
        vars.overlay_file(&env_file);
        let dirs = Dirs::from_env(&vars);

        let port: u16 = parse_port(&vars, "MCP_GRAFANA_PORT", 8775)?;
        let healthz_port = match vars.get("MCP_GRAFANA_HEALTHZ_PORT") {
            Some(_) => parse_port(&vars, "MCP_GRAFANA_HEALTHZ_PORT", 0)?,
            None => port.checked_add(1).unwrap_or(port),
        };
        let guardrail_mode = vars
            .get("MCP_GRAFANA_GUARDRAIL_MODE")
            .unwrap_or_else(|| "enforce".into());
        if !matches!(guardrail_mode.as_str(), "off" | "shadow" | "enforce") {
            bail!("invalid MCP_GRAFANA_GUARDRAIL_MODE: {guardrail_mode} (off|shadow|enforce)");
        }

        Ok(Config {
            grafana_url: vars
                .get("GRAFANA_URL")
                .map(|u| u.trim_end_matches('/').to_string()),
            port,
            healthz_port,
            cache: vars
                .get("MCP_GRAFANA_CACHE")
                .map(PathBuf::from)
                .unwrap_or_else(|| dirs.config.join(APP).join("session.json")),
            state_dir: dirs.state.join(APP),
            upstream_bin: vars
                .get("MCP_GRAFANA_UPSTREAM_BIN")
                .map(PathBuf::from)
                .unwrap_or_else(|| find_upstream(&vars, &dirs)),
            readonly: vars.flag("MCP_GRAFANA_READONLY", true),
            write_tools: vars.get("MCP_GRAFANA_ENABLE_WRITE_TOOLS"),
            enable_query: vars.flag("MCP_GRAFANA_ENABLE_QUERY", false),
            tool_config: vars.get("MCP_GRAFANA_CONFIG"),
            guardrail_mode,
            selective_labels: vars.flag("MCP_GRAFANA_REQUIRE_SELECTIVE_LABELS", false),
            login_path: vars
                .get("MCP_GRAFANA_LOGIN_PATH")
                .unwrap_or_else(|| DEFAULT_LOGIN_PATH.into()),
            browser: vars.get("MCP_GRAFANA_BROWSER"),
            env_file,
        })
    }

    /// Flags for the upstream mcp-grafana server: read-only unless opted out, writes opt-in per tool.
    pub fn upstream_flags(&self) -> Vec<String> {
        let mut f = Vec::new();
        if self.readonly {
            f.push("--disable-write".into());
        }
        if let Some(tools) = &self.write_tools {
            f.extend(["--enable-write-tools".into(), tools.clone()]);
        }
        if self.enable_query {
            f.push("--enable-query".into());
        }
        if let Some(c) = &self.tool_config {
            f.extend(["--config".into(), c.clone()]);
        }
        f.extend([
            "--prometheus-guardrail-mode".into(),
            self.guardrail_mode.clone(),
            "--loki-guardrail-mode".into(),
            self.guardrail_mode.clone(),
        ]);
        if self.selective_labels {
            f.push("--prometheus-guardrail-require-selective-labels".into());
        }
        f
    }

    pub fn pid_file(&self) -> PathBuf {
        self.state_dir.join("server.pid")
    }

    pub fn log_file(&self) -> PathBuf {
        self.state_dir.join("server.log")
    }
}

fn parse_port(vars: &Vars, key: &str, default: u16) -> Result<u16> {
    match vars.get(key) {
        Some(v) => v.parse().map_err(|_| anyhow::anyhow!("invalid {key}: {v}")),
        None => Ok(default),
    }
}

/// ~/.local/bin/mcp-grafana (where install.sh puts it), else `mcp-grafana` on PATH.
fn find_upstream(vars: &Vars, dirs: &Dirs) -> PathBuf {
    let local = dirs.home.join(".local/bin/mcp-grafana");
    if local.is_file() {
        return local;
    }
    if let Some(path) = vars.get("PATH") {
        for dir in std::env::split_paths(&path) {
            let candidate = dir.join("mcp-grafana");
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    local
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars(pairs: &[(&str, &str)]) -> Vars {
        let mut v = Vars::default();
        v.set("HOME", "/home/u");
        v.set("MCP_GRAFANA_ENV", "/nonexistent");
        for (k, val) in pairs {
            v.set(k, val);
        }
        v
    }

    fn flags(pairs: &[(&str, &str)]) -> String {
        Config::from_vars(vars(pairs))
            .unwrap()
            .upstream_flags()
            .join(" ")
    }

    const G: &str = "--prometheus-guardrail-mode enforce --loki-guardrail-mode enforce";

    #[test]
    fn upstream_flags_match_the_documented_defaults() {
        assert_eq!(flags(&[]), format!("--disable-write {G}"));
        assert_eq!(flags(&[("MCP_GRAFANA_READONLY", "false")]), G);
        assert_eq!(
            flags(&[(
                "MCP_GRAFANA_ENABLE_WRITE_TOOLS",
                "update_dashboard,alerting_rules_write"
            )]),
            format!(
                "--disable-write --enable-write-tools update_dashboard,alerting_rules_write {G}"
            )
        );
        assert_eq!(
            flags(&[("MCP_GRAFANA_ENABLE_QUERY", "true")]),
            format!("--disable-write --enable-query {G}")
        );
        assert_eq!(
            flags(&[("MCP_GRAFANA_CONFIG", "/tmp/profile.yaml")]),
            format!("--disable-write --config /tmp/profile.yaml {G}")
        );
        assert_eq!(
            flags(&[("MCP_GRAFANA_GUARDRAIL_MODE", "shadow")]),
            "--disable-write --prometheus-guardrail-mode shadow --loki-guardrail-mode shadow"
        );
        assert_eq!(
            flags(&[("MCP_GRAFANA_REQUIRE_SELECTIVE_LABELS", "true")]),
            format!("--disable-write {G} --prometheus-guardrail-require-selective-labels")
        );
    }

    #[test]
    fn invalid_guardrail_mode_is_rejected() {
        assert!(Config::from_vars(vars(&[("MCP_GRAFANA_GUARDRAIL_MODE", "bogus")])).is_err());
    }

    #[test]
    fn defaults_and_paths() {
        let c = Config::from_vars(vars(&[("GRAFANA_URL", "https://g.example.com/")])).unwrap();
        assert_eq!(c.grafana_url.as_deref(), Some("https://g.example.com"));
        assert_eq!((c.port, c.healthz_port), (8775, 8776));
        assert_eq!(
            c.cache,
            PathBuf::from("/home/u/.config/grafana-sso-mcp/session.json")
        );
        assert_eq!(
            c.state_dir,
            PathBuf::from("/home/u/.local/state/grafana-sso-mcp")
        );
        assert_eq!(c.login_path, DEFAULT_LOGIN_PATH);
    }

    #[test]
    fn env_file_overrides_process_and_expands() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("env");
        std::fs::write(
            &file,
            "# comment\nexport GRAFANA_URL=https://file.example.com\nMCP_GRAFANA_CACHE=~/c/s.json\nMCP_GRAFANA_LOGIN_PATH='/login/sso'\nMCP_GRAFANA_CONFIG=\"$HOME/p.yaml\"\nMCP_GRAFANA_PORT=9000 # trailing\n",
        )
        .unwrap();
        let mut v = vars(&[("GRAFANA_URL", "https://process.example.com")]);
        v.set("MCP_GRAFANA_ENV", file.to_str().unwrap());
        let c = Config::from_vars(v).unwrap();
        assert_eq!(c.grafana_url.as_deref(), Some("https://file.example.com"));
        assert_eq!(c.cache, PathBuf::from("/home/u/c/s.json"));
        assert_eq!(c.login_path, "/login/sso");
        assert_eq!(c.tool_config.as_deref(), Some("/home/u/p.yaml"));
        assert_eq!((c.port, c.healthz_port), (9000, 9001));
    }
}
