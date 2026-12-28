# For agents

To use netoracle, read [skills/netoracle/SKILL.md](skills/netoracle/SKILL.md). To change it:

- `crates/net-core` is the model that everything shares. `net-parse` turns files into it: `netpipe.rs`, `iptables.rs`, `nft.rs`, `k8s.rs`, `cluster.rs` (ClusterNetworkPolicy, Cilium, Calico), `aws.rs`; `spec.txt` is the language as agents see it and must stay under 800 tokens.
- `net-verify`: `space.rs` has the packet sets, `route.rs` computes routes (connected, static, OSPF, BGP), `sim.rs` sends sets through the network, `checks.rs` has assertions and findings, `diff.rs` compares.
- `net-render` draws (`scene.rs` has the SVG and PNG output). `net-cli` is the command line, web server (`http.rs`) and MCP server (`mcp.rs`, `rpc.rs`; `report.rs` writes notes for GitHub and SARIF; `session.rs` remembers configurations and applies changes to them). `net-wasm` is the browser version, `npm/` the package around it, `web/index.html` the page.
- A fixture in `fixtures/` is a text file with `-- NAME --` before each input and `-- want --` before the expected result. `crates/net-verify/tests/fixtures.rs` says what `want` can hold. Work the answer out by hand; never copy what the program prints.
- After a change: `bash build.sh`, `cargo fmt`, `cargo test`, `cargo clippy --all-targets --workspace -- -D warnings`, `node tests/web.mjs`, `bash tests/npm.sh`, `node bench/bench.mjs`; for the MCP server also `npm ci --prefix tests && node tests/mcp.mjs`.
- A change to `sim.rs` or `space.rs` also needs `ORACLE_ROUNDS=20000 cargo test --release -p netoracle-verify --test oracle`. A change to `iptables.rs`, `nft.rs` or `sim.rs` needs `sudo python3 tests/firewall.py target/release/netoracle` on Linux, which CI runs; `--dry` works anywhere.
