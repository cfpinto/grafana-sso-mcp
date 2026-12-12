#!/usr/bin/env bash
# Build grafana-sso-mcp and the official mcp-grafana, and install both into ~/.local/bin.
#   SKIP_UPSTREAM=1  only build grafana-sso-mcp
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
BIN_DIR="${BIN_DIR:-$HOME/.local/bin}"
VERSION="$(tr -d '[:space:]' < "$ROOT/MCP_GRAFANA_VERSION")"
# Dependency versions raised over the upstream tag for known vulnerabilities. Upstream code is not changed.
DEP_BUMPS=(golang.org/x/net@v0.64.0)

mkdir -p "$BIN_DIR"
cargo build --release --locked --manifest-path "$ROOT/Cargo.toml"
install -m 755 "$ROOT/target/release/grafana-sso-mcp" "$BIN_DIR/grafana-sso-mcp"
echo "installed $BIN_DIR/grafana-sso-mcp"

[ "${SKIP_UPSTREAM:-0}" = 1 ] && exit 0
command -v go >/dev/null || { echo "go is needed to build mcp-grafana $VERSION (or set SKIP_UPSTREAM=1 and install it yourself)" >&2; exit 1; }
src="$(mktemp -d)"; trap 'rm -rf "$src"' EXIT
git -c advice.detachedHead=false clone -q --depth 1 --branch "$VERSION" https://github.com/grafana/mcp-grafana "$src"
( cd "$src" && go get "${DEP_BUMPS[@]}" && CGO_ENABLED=0 go build -trimpath -o "$BIN_DIR/mcp-grafana" ./cmd/mcp-grafana )
echo "installed $BIN_DIR/mcp-grafana ($VERSION, official source; raised: ${DEP_BUMPS[*]})"
