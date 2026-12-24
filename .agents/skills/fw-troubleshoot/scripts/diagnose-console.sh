#!/usr/bin/env bash
# 只读采集。请保留同目录的 diagnose.py，运行 --help 查看参数。
set -eu
dir="$(cd -- "$(dirname -- "$0")" && pwd)"
if ! command -v python3 >/dev/null 2>&1 || [[ ! -r "$dir/diagnose.py" ]]; then
  echo '需要 Python 3.6+ 和同目录的 diagnose.py，请完整解压离线包。' >&2
  exit 2
fi
exec python3 -I -B "$dir/diagnose.py" console "$@"
