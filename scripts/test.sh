#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo check --locked -p reign-service --no-default-features
cargo check --locked -p reign-client --no-default-features
cargo build --locked --workspace --bins --examples
RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$HOME=/builder --remap-path-prefix=$PWD=/src --remap-path-scope=all" \
    cargo build --locked -p preferences --release --target wasm32-unknown-unknown
python3 -B tests/e2e.py
python3 -B tests/onboarding.py
python3 -B tests/storage.py
python3 -B tests/directory.py
cargo build --locked --release -p reign-package --bin reign-pack
REIGN_PACK="$PWD/target/release/reign-pack" python3 -B tests/services.py
