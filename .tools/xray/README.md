# Xray-core 二进制（本地开发用，不提交）

本目录只放脚本与说明；**`xray` 二进制、`*.zip`、`*.dgst` 均不提交**（见仓库根目录
`.gitignore`）。Docker 镜像内由 `Dockerfile` 在构建时按同样方式下载校验。

## 当前版本

- **Xray-core v26.11.9**（XTLS/Xray-core，2026-11-09，commit `676eaf6`，Go 1.27.3 编译）
- 官方 release：https://github.com/XTLS/Xray-core/releases/tag/v26.11.9
- 该版本在 GitHub Releases 页标记为 **Latest**。注意 v26.10.10 / v26.10.17 已被官方撤回，
  v26.10.29 被 v26.10.31 取代，不要用这些版本。

## 校验（已验证通过）

官方每个 release 资产都附带 `.dgst` 文件，内含 MD5 / SHA1 / SHA2-256 / SHA2-512：

```bash
# v26.11.9 的 SHA2-256（见 Xray-linux-64.zip.dgst）
echo "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82  Xray-linux-64.zip" | sha256sum -c -
./xray version   # 应输出：Xray 26.11.9 (Xray, Penetrates Everything.) 676eaf6 (go1.27.3 linux/amd64)
```

## 重新获取

```bash
./install.sh            # 下载 v26.11.9 并校验 SHA-256，解压到本目录
./install.sh v26.11.9   # 显式指定版本（须是官方 release tag，去掉前缀 v 亦可）
```

升级版本时：改 `install.sh` 与 `Dockerfile` 里的 `XRAY_VERSION` 与期望 SHA-256，
核对官方 `.dgst` 后再提交（只提交脚本与本文档，不提交二进制）。
