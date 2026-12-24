#!/usr/bin/env bash
set -euo pipefail

# 用法：
#   ./fw-console/export-offline.sh                 # 使用当前已构建的 fw-console:local
#   ./fw-console/export-offline.sh linux/amd64     # 为 x86_64 内网管理机重新交叉构建并导出

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

TARGET_PLATFORM="${1:-}"
OUT_DIR="$ROOT_DIR/dist"
mkdir -p "$OUT_DIR"

if [[ -n "$TARGET_PLATFORM" ]]; then
  echo ">>> 构建目标平台镜像: $TARGET_PLATFORM"
  docker buildx build --platform "$TARGET_PLATFORM" -t fw-console:local -f ./fw-console/Dockerfile --load .
  ARCH_TAG="${TARGET_PLATFORM//\//-}"
else
  ARCH_TAG="$(docker image inspect fw-console:local --format '{{.Os}}-{{.Architecture}}')"
fi

STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE_DIR"' EXIT

echo ">>> 导出镜像 fw-console:local ($ARCH_TAG) ..."
docker save fw-console:local -o "$STAGE_DIR/fw-console.tar"

echo ">>> 复制编排文件与文档 ..."
cp compose.fw-console.yaml "$STAGE_DIR/"
cp .env.example "$STAGE_DIR/"
cp README-内网部署.md "$STAGE_DIR/"
cp README-使用手册.md "$STAGE_DIR/"
if command -v python3 >/dev/null 2>&1; then
  python3 -B fw-console/troubleshoot.py
  cp "$OUT_DIR/fw-troubleshoot.zip" "$STAGE_DIR/"
else
  echo "未检测到 Python 3，可在部署后从控制台「故障排查」下载离线工具包。"
fi
if [[ -f servers-3envs-45hosts.csv ]]; then
  cp servers-3envs-45hosts.csv "$STAGE_DIR/"
fi

BUNDLE="$OUT_DIR/fw-console-offline-${ARCH_TAG}.tar.gz"
tar -czf "$BUNDLE" -C "$STAGE_DIR" .
chmod 644 "$BUNDLE"

echo ""
echo ">>> 打包完成: $BUNDLE"
ls -lh "$BUNDLE"
