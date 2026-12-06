#!/usr/bin/env bash
# Builds @rsauth/vault: compiles rsauth-vault-wasm for wasm32 (release) and generates the
# JavaScript glue into packages/vault/pkg (git-ignored). The wasm-bindgen CLI must match the
# crate's pinned version in the root Cargo.toml (`cargo install wasm-bindgen-cli --version <it>`).
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
cd "$root"

# wasm-bindgen reads the target_features section that `strip = true` would remove.
CARGO_PROFILE_RELEASE_STRIP=false cargo build -q -p rsauth-vault-wasm \
  --target wasm32-unknown-unknown --release
wasm-bindgen --target web --out-dir packages/vault/pkg \
  target/wasm32-unknown-unknown/release/rsauth_vault_wasm.wasm
