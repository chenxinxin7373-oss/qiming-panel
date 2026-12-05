#!/usr/bin/env bash
# 下载官方 Xray-core 二进制并校验 SHA-256（XTLS/Xray-core）。
# 用法：./install.sh [v26.11.9]   （默认 v26.11.9，版本号须与 .dgst 核对）
# 只把二进制放到本目录；不装到系统目录、不改 PATH。
set -euo pipefail

VERSION="${1:-v26.11.9}"
VERSION="${VERSION#v}"
DIR="$(cd "$(dirname "$0")" && pwd)"
ARCH="${XRAY_ARCH:-64}"
ZIP="Xray-linux-${ARCH}.zip"
URL="https://github.com/XTLS/Xray-core/releases/download/v${VERSION}/${ZIP}"

# 各版本期望 SHA-256（来自官方 ${ZIP}.dgst，升级版本时同步更新）：
case "$VERSION" in
  26.11.9) EXPECTED="b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82" ;;
  *) echo "unknown version $VERSION: add its SHA-256 from the official .dgst first" >&2; exit 1 ;;
esac

cd "$DIR"
echo "downloading $URL ..."
curl -sfLO "$URL"
curl -sfLO "$URL.dgst"
echo "$EXPECTED  $ZIP" | sha256sum -c -
# 再与官方 .dgst 文件里的 SHA2-256 交叉核对（防脚本里写错期望值）:
grep -q "$EXPECTED" "$ZIP.dgst" || { echo "checksum not found in official .dgst" >&2; exit 1; }
unzip -o -q "$ZIP" xray
chmod +x xray
./xray version
echo "xray installed at $DIR/xray"
