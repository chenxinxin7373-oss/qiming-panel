#!/usr/bin/env bash
# 启明 Qiming — 一键安装脚本骨架（v0.1）
# Installs the Master binary + systemd unit + official Xray-core binary
# on a Debian/Ubuntu host.
# Usage: sudo ./deploy/install.sh
# Xray-core v26.11.9 is downloaded from the official XTLS/Xray-core
# release and verified against the SHA-256 in the release's .dgst file
# (keep XRAY_VERSION / XRAY_SHA256 in sync with Dockerfile and
# .tools/xray/install.sh).
set -euo pipefail

INSTALL_DIR="${INSTALL_DIR:-/opt/qiming-panel}"
BIN="${BIN:-./bin/qiming}"
XRAY_VERSION="${XRAY_VERSION:-26.11.9}"
XRAY_SHA256="${XRAY_SHA256:-b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82}"

if [[ $EUID -ne 0 ]]; then
  echo "please run as root (sudo ./deploy/install.sh)" >&2
  exit 1
fi

if [[ ! -x "$BIN" ]]; then
  echo "binary not found: $BIN — run 'make build' first" >&2
  exit 1
fi

id -u qiming >/dev/null 2>&1 || useradd --system --home-dir "$INSTALL_DIR" --shell /usr/sbin/nologin qiming
mkdir -p "$INSTALL_DIR/data" "$INSTALL_DIR/data/xray"
cp "$BIN" "$INSTALL_DIR/qiming"
cp ./bin/qiming-agent "$INSTALL_DIR/qiming-agent" 2>/dev/null || true
cp deploy/systemd/qiming.service /etc/systemd/system/qiming.service

# Xray-core: download the official release asset, verify it, install it.
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
cd "$TMP"
curl -sfLO "https://github.com/XTLS/Xray-core/releases/download/v${XRAY_VERSION}/Xray-linux-64.zip"
curl -sfLO "https://github.com/XTLS/Xray-core/releases/download/v${XRAY_VERSION}/Xray-linux-64.zip.dgst"
echo "${XRAY_SHA256}  Xray-linux-64.zip" | sha256sum -c -
grep -q "${XRAY_SHA256}" Xray-linux-64.zip.dgst
unzip -o -q Xray-linux-64.zip xray
install -m 0755 xray "$INSTALL_DIR/xray"
"$INSTALL_DIR/xray" version

chown -R qiming:qiming "$INSTALL_DIR"
chmod 700 "$INSTALL_DIR/data"
systemctl daemon-reload
systemctl enable --now qiming
echo "qiming installed. Health: curl http://127.0.0.1:12889/api/v1/health"
echo "First-run admin: see the service log (journalctl -u qiming) or set QIMING_ADMIN_USER/QIMING_ADMIN_PASSWORD before starting."
