#!/bin/bash
# Builds the WASM and its JavaScript into web/, then the program, which holds the page.
set -e; cd "$(dirname "$0")"
# The WASM is part of the repository: no folder names of the computer that built it.
home="${CARGO_HOME:-$HOME/.cargo}"; if command -v cygpath > /dev/null; then home=$(cygpath -w "$home"); fi
cargo build -q --release -p net-wasm --target wasm32-unknown-unknown --config "target.wasm32-unknown-unknown.rustflags=['--remap-path-prefix=$home=cargo']"
wasm-bindgen --target web --no-typescript --out-dir web --out-name netoracle target/wasm32-unknown-unknown/release/net_wasm.wasm
gzip -9 -n -c web/netoracle_bg.wasm > web/netoracle_bg.wasm.gz
cargo build -q --release -p netoracle
ls -l web/netoracle_bg.wasm target/release/netoracle* | grep -E "wasm$|exe$|netoracle$" | awk '{print $5, $NF}'
