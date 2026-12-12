# grafana-sso-mcp

Let a coding agent use Grafana as **you**: your SSO login, your Grafana role, no
service account and no shared token.

`grafana-sso-mcp` runs the official, unmodified
[Grafana MCP server](https://github.com/grafana/mcp-grafana) and puts a small
loopback auth proxy between it and Grafana. The proxy signs requests with your
own Grafana session, which you get by logging in through your normal SSO page
(Keycloak, Entra ID, Okta, AWS IAM Identity Center, …).

## How it behaves

- **Login on demand.** The first Grafana tool call opens a browser window at
  your SSO page. You log in; the window closes. Nothing opens at startup.
- **Nothing of your IdP is kept.** Each login uses a fresh, temporary browser
  profile that is deleted afterwards. Only the Grafana site's cookies are saved,
  in `~/.config/grafana-sso-mcp/session.json` (mode 0600).
- **Normal renewal only.** When Grafana asks for it, the proxy renews the
  session through Grafana's own rotate endpoint, and only while you make
  requests.
- **No silent re-login.** When Grafana ends the session (logout, idle timeout,
  maximum lifetime), the tool call fails with a clear message and the next one
  opens the login window again. Your organisation's session rules stay in force.
- **Locked to the MCP server.** The proxy listens on 127.0.0.1 and accepts only
  requests that carry a random secret made at each start and given only to the
  MCP server. Other local programs cannot borrow your session through it.
- **Read-only by default.** Write tools are opt-in, one by one. Prometheus and
  Loki query-cost guardrails are on (`enforce`).

## Install

Needs Rust, Go (to build the official MCP server) and Chrome, Brave, Edge or
Chromium.

```bash
git clone https://github.com/cfpinto/grafana-sso-mcp.git
cd grafana-sso-mcp
./install.sh            # installs grafana-sso-mcp and mcp-grafana into ~/.local/bin
```

`install.sh` builds mcp-grafana from the official source at the tag in
`MCP_GRAFANA_VERSION`. It changes no upstream code; it only raises the
dependency versions listed in `DEP_BUMPS` when the tag ships a known
vulnerability.

## Use

```bash
mkdir -p ~/.config/grafana-sso-mcp
echo 'GRAFANA_URL=https://grafana.example.com' > ~/.config/grafana-sso-mcp/env
grafana-sso-mcp up
```

Then add the server to your MCP client, for example Claude Code:

```bash
claude mcp add --transport http grafana http://127.0.0.1:8775/mcp
```

| command | what it does |
|---|---|
| `grafana-sso-mcp up` | start in the background; restarts when the binary is newer |
| `grafana-sso-mcp down` | stop |
| `grafana-sso-mcp status` | server state and a live `/api/user` check of the session |
| `grafana-sso-mcp flags` | the flags given to mcp-grafana |
| `grafana-sso-mcp login` | log in now instead of at the first tool call |
| `grafana-sso-mcp logout` | delete the saved session |
| `grafana-sso-mcp serve` | run in the foreground (what `up` starts) |

The log is `~/.local/state/grafana-sso-mcp/server.log`.

## Configuration

Put settings in `~/.config/grafana-sso-mcp/env` (or the file named by
`MCP_GRAFANA_ENV`), one `KEY=value` per line, or export them. The file wins
over the environment.

| variable | default | meaning |
|---|---|---|
| `GRAFANA_URL` | — | your Grafana (required) |
| `MCP_GRAFANA_LOGIN_PATH` | `/login/generic_oauth` | where SSO starts; `/login/sso` for Amazon Managed Grafana with IAM Identity Center |
| `MCP_GRAFANA_BROWSER` | autodetect | `chrome`, `brave`, `msedge`, `chromium`, or a path |
| `MCP_GRAFANA_PORT` | `8775` | MCP endpoint; healthz is port + 1 |
| `MCP_GRAFANA_HEALTHZ_PORT` | port + 1 | healthz listener |
| `MCP_GRAFANA_CACHE` | `~/.config/grafana-sso-mcp/session.json` | session file |
| `MCP_GRAFANA_READONLY` | `true` | `false` enables every write tool |
| `MCP_GRAFANA_ENABLE_WRITE_TOOLS` | — | comma-separated write tools to allow while read-only, e.g. `update_dashboard,alerting_rules_write` |
| `MCP_GRAFANA_ENABLE_QUERY` | `false` | raw SQL query tools |
| `MCP_GRAFANA_CONFIG` | — | mcp-grafana tool-profile YAML |
| `MCP_GRAFANA_GUARDRAIL_MODE` | `enforce` | Prometheus and Loki guardrails: `off`, `shadow`, `enforce` |
| `MCP_GRAFANA_REQUIRE_SELECTIVE_LABELS` | `false` | require a positive label matcher in PromQL |
| `MCP_GRAFANA_UPSTREAM_BIN` | `~/.local/bin/mcp-grafana` | the official server binary |

Grafana still decides what you may do: the tools act with your own role.

## Risks to know

- Text inside Grafana (panel titles, log lines, annotations) reaches the agent
  and can try to steer it. Keep write tools to the ones you need.
- The MCP endpoint on 127.0.0.1:8775 has no authentication of its own; any local
  program can call its tools as you.

## Development

```bash
cargo test                 # unit tests and proxy tests against a fake Grafana
cargo clippy --all-targets
```

## Moving from mcp-grafana-chromeauth

`grafana-sso-mcp up` moves `~/.config/mcp-grafana-chromeauth` to
`~/.config/grafana-sso-mcp` once (your env file and session keep working), stops
the old server and session keeper, and deletes the old persistent browser
profile. Delete the old binary yourself.

## License

Apache-2.0, see [LICENSE](./LICENSE). Not affiliated with Grafana Labs;
"Grafana" is their trademark.

## Inspired by

[code-acrobat/mcp-grafana-chromeauth](https://github.com/code-acrobat/mcp-grafana-chromeauth)
