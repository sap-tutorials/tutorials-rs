#!/usr/bin/env bash
set -euo pipefail

BIN_NAME="${1:?usage: build-mta-bin.sh <binary-name>}"

rm -rf dist
mkdir -p dist

if [ -n "${PREBUILT_BIN_DIR:-}" ] && [ -f "${PREBUILT_BIN_DIR}/${BIN_NAME}" ]; then
  cp "${PREBUILT_BIN_DIR}/${BIN_NAME}" "dist/${BIN_NAME}"
else
  if command -v cargo-zigbuild >/dev/null 2>&1; then
    cargo zigbuild --release --target x86_64-unknown-linux-musl --bin "${BIN_NAME}"
  else
    cargo build --release --target x86_64-unknown-linux-musl --bin "${BIN_NAME}"
  fi
  cp "target/x86_64-unknown-linux-musl/release/${BIN_NAME}" "dist/${BIN_NAME}"
fi

printf 'web: ./%s\n' "${BIN_NAME}" > dist/Procfile
chmod +x "dist/${BIN_NAME}"
