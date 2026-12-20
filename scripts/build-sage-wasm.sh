#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${ROOT_DIR}/npm/sage-wasm/pkg"
TARGET_DIR="${CARGO_TARGET_DIR:-${ROOT_DIR}/target}"

echo "Building tutorials-sage-wasm (wasm32-unknown-unknown, profile=wasm-release)..."
cargo build \
  --manifest-path "${ROOT_DIR}/Cargo.toml" \
  --profile wasm-release \
  --target wasm32-unknown-unknown \
  -p tutorials-sage-wasm

WASM_IN="${TARGET_DIR}/wasm32-unknown-unknown/wasm-release/tutorials_sage_wasm.wasm"
rm -rf "${OUT_DIR}"
mkdir -p "${OUT_DIR}"

echo "Running wasm-bindgen (--target nodejs)..."
wasm-bindgen "${WASM_IN}" \
  --target nodejs \
  --out-dir "${OUT_DIR}" \
  --out-name tutorials_sage_wasm

if command -v wasm-opt >/dev/null 2>&1; then
  echo "Optimizing .wasm with wasm-opt -Oz..."
  wasm-opt -Oz --enable-bulk-memory --enable-nontrapping-float-to-int \
    "${OUT_DIR}/tutorials_sage_wasm_bg.wasm" \
    -o "${OUT_DIR}/tutorials_sage_wasm_bg.wasm"
else
  echo "Note: wasm-opt not found in PATH; skipping binaryen size optimization."
fi

ls -lh "${OUT_DIR}"
GZIP_BYTES="$(gzip -c "${OUT_DIR}/tutorials_sage_wasm_bg.wasm" | wc -c)"
echo "tutorials_sage_wasm_bg.wasm gzipped size: ${GZIP_BYTES} bytes"
