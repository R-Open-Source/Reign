#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo check --locked -p reign-service --no-default-features
cargo check --locked -p reign-client --no-default-features
cargo build --locked --workspace --bins --examples
cargo build --locked -p preferences --release --target wasm32-unknown-unknown
python3 -B tests/e2e.py
cargo build --locked --release -p reign-package --bin reign-pack
REIGN_PACK="$PWD/target/release/reign-pack" python3 -B tests/services.py
