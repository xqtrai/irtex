#!/usr/bin/env bash
# Builds release bundles in dist/: the binary next to rules/, config/, iocs/, kev/ and tools/.
#   tools/package.sh            Linux (and Windows when target/x86_64-pc-windows-gnu/release/irtex.exe exists)
set -euo pipefail
cd "$(dirname "$0")/.."
ver=$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)
mkdir -p dist

bundle() {   # name binary archive-command
  local name=$1 bin=$2
  local d="dist/$name"
  rm -rf -- "$d"
  mkdir -p "$d/tools" "$d/tests"
  cp "$bin" "$d/"
  cp -r rules config iocs kev "$d/"
  cp tools/irtex_update.py "$d/tools/"
  cp tests/gen_logs.py "$d/tests/"
  cp -r tests/samples "$d/tests/"
  cp README.md NOTICE.md LICENSE CHANGELOG.md THIRD-PARTY-LICENSES.txt "$d/"
  cp -r LICENSES "$d/"
  cp -r docs "$d/"
  find "$d" -name '__pycache__' -prune -exec rm -rf {} +
}

cargo build --release
bundle "irtex-$ver-linux-x86_64" target/release/irtex
tar -C dist -czf "dist/irtex-$ver-linux-x86_64.tar.gz" "irtex-$ver-linux-x86_64"
echo "dist/irtex-$ver-linux-x86_64.tar.gz"

win=target/x86_64-pc-windows-gnu/release/irtex.exe
if [ -f "$win" ]; then
  bundle "irtex-$ver-windows-x86_64" "$win"
  (cd dist && rm -f "irtex-$ver-windows-x86_64.zip" && zip -qr "irtex-$ver-windows-x86_64.zip" "irtex-$ver-windows-x86_64")
  echo "dist/irtex-$ver-windows-x86_64.zip"
fi
