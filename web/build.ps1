# Build the browser client on Windows: Rust -> WebAssembly -> web\pkg.
# Needs: rustup target add wasm32-unknown-unknown
#        cargo install wasm-bindgen-cli --version <version in Cargo.lock>
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')

cargo build -p ephemera-web --release --target wasm32-unknown-unknown
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$lock = Get-Content Cargo.lock -Raw
$want = [regex]::Match($lock, 'name = "wasm-bindgen"\r?\nversion = "([^"]+)"').Groups[1].Value
$have = (wasm-bindgen --version).Split(' ')[1]
if ($want -ne $have) {
  Write-Error "wasm-bindgen-cli $have does not match the library ($want). Run: cargo install wasm-bindgen-cli --version $want"
}

if (Test-Path web\pkg) { Remove-Item -Recurse -Force web\pkg }
wasm-bindgen --target web --no-typescript --out-dir web\pkg `
  target\wasm32-unknown-unknown\release\ephemera_web.wasm
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Host 'Built web\pkg. Serve it with: $env:WEB_DIR="web"; cargo run -p ephemera-server'
