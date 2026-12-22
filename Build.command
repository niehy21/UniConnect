#!/bin/bash
# Build locally. No Apple account or certificate is required.
set -eo pipefail
cd "$(dirname "$0")"
if ! xcode-select -p >/dev/null 2>&1; then
    echo "请先通过 xcode-select --install 安装 Xcode 命令行工具。"
    exit 1
fi
bash build-macos.sh --test
open build/macos
