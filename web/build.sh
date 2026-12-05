#!/usr/bin/env bash
# Build the browser client: Rust -> WebAssembly -> web/pkg.
#
# Needs: the wasm32-unknown-unknown target (rustup target add
# wasm32-unknown-unknown) and wasm-bindgen-cli at the version in Cargo.lock
# (cargo install wasm-bindgen-cli --version <that version>).
#
# Offline or without rustup's prebuilt target, set BUILD_STD=1 to build the
# standard library from rust-src instead (needs the rust-src component).
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ "${BUILD_STD:-0}" == "1" ]]; then
  RUSTC_BOOTSTRAP=1 cargo build -p ephemera-web --release \
    --target wasm32-unknown-unknown -Z build-std=std,panic_abort
else
  cargo build -p ephemera-web --release --target wasm32-unknown-unknown
fi

want=$(grep -A1 'name = "wasm-bindgen"' Cargo.lock | sed -n 's/version = "\(.*\)"/\1/p')
have=$(wasm-bindgen --version | awk '{print $2}')
if [[ "$want" != "$have" ]]; then
  echo "wasm-bindgen-cli $have does not match the library ($want):" >&2
  echo "  cargo install wasm-bindgen-cli --version $want" >&2
  exit 1
fi

rm -rf web/pkg
wasm-bindgen --target web --no-typescript --out-dir web/pkg \
  target/wasm32-unknown-unknown/release/ephemera_web.wasm
echo "Built web/pkg. Serve it with: WEB_DIR=web cargo run -p ephemera-server"
