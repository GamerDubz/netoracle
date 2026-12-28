# netoracle

Checks a network configuration for every possible packet, before you apply it.

```
$ netoracle diff office.net office-new.net
newly allowed:
  ! inet -> db  tcp/5432  (any -> 203.0.113.2)
      by fw/forward#2 (line 13)
...
no longer holds: inet -> db blocked
this change needs a look before it goes out
```

![The same change as a picture: red is newly open from outside](docs/change.png)

It reads the rules and routes you already have (`iptables-save`, `nft list ruleset`, Kubernetes, Cilium and Calico policies, Terraform for AWS), or a short
language for whole networks. It does not try a few packets: it computes the set of all packets that get through, IPv4 and IPv6, so "blocked" means blocked
from every address and port. One small program, no Docker, no SMT solver, nothing leaves your computer.

## Install

Download the program for Windows or Linux from the [releases](https://github.com/GamerDubz/netoracle/releases), unpack it and run it.
Or install it, also on a Mac, from [crates.io](https://crates.io/crates/netoracle) with Rust 1.90 or newer:

```
cargo install netoracle
```

Or run the WASM version with Node 20 or newer, without installing anything:

```
npx -p https://github.com/GamerDubz/netoracle/releases/latest/download/netoracle-npm.tgz netoracle eval rules.v4
```

### As a plugin for Claude Code or Codex

The plugin has the MCP server and the skills that tell an agent how to work with it. It needs the program: `netoracle` must be on the PATH, as `cargo install netoracle` puts it.

```
claude plugin marketplace add GamerDubz/netoracle
claude plugin install netoracle@netoracle
```

```
codex plugin marketplace add GamerDubz/netoracle
codex plugin add netoracle@netoracle
```

## Try it

```
$ netoracle eval examples/rules.v4
ERROR examples/rules.v4:8: `-A INPUT -s 10.6.6.6/32 -p tcp -m tcp --dport 22 -j DROP` never takes effect: line 7 matches those packets first and does something else [shadowed-rule]
      fix: move it before those rules, or remove it
warn  examples/rules.v4:9: `-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT` lets any address in the world connect to SSH (22) [open-to-world]
      fix: limit the source addresses
```

To say what must be true, describe the network and add assertions. The whole language is one page: `netoracle spec`.

```
cloud inet 203.0.113.1/30
router fw wan=203.0.113.2/30 staff=10.0.1.1/24 servers=10.0.2.1/24
host web 10.0.2.10/24 gw 10.0.2.1
host db 10.0.2.20/24 gw 10.0.2.1 sensitive

fw | route default via 203.0.113.1
   | dnat tcp/443 any -> 203.0.113.2 to web:8443
   | forward allow tcp/8443 any -> web
   | iptables rules.v4                    # or use the real rules of that machine

assert inet -> web tcp/443 reachable via fw
assert inet -> db blocked
```

## What it finds

| Finding | Meaning |
|---|---|
| assertion fails | with one packet that proves it, the way it takes and the line that lets it through or stops it |
| shadowed-rule | an earlier rule takes all packets of this one, and does something else |
| redundant-rule, never-matches, unreachable-rule | rules that do nothing |
| exposed, open-to-world | risky services or `sensitive` hosts that the outside can connect to |
| forwarding-loop | packets go round in a circle |
| blackhole, bad-next-hop | packets go to a place that cannot pass them on |
| not-read | a policy that is left out of the answer |
| bgp-peer-down, bgp-unstable, duplicate-ip, no-pods | the configuration cannot work as written |

`diff` lists every group of packets that a change newly allows or blocks, which assertions break, and which findings are new.

## What it reads

| Input | How much of it |
|---|---|
| net-pipe, its own language | static routes, OSPF (areas, costs, redistribution), BGP (preferences, prepending, MED, route reflection), VRFs, stateful and stateless filters, source and destination NAT |
| `iptables-save`, `ip6tables-save` | filter, nat and raw rules, own chains, connection states, multiport, interfaces, address ranges |
| `nft list ruleset` | tables, chains, sets, maps in verdicts, priorities, nat |
| Kubernetes YAML | NetworkPolicy for pods and namespaces, `ipBlock`, `endPort`, named ports |
| Cluster-wide policies | ClusterNetworkPolicy (admin and baseline tier, priority, Accept, Deny, Pass), and the older AdminNetworkPolicy and BaselineAdminNetworkPolicy |
| Cilium | CiliumNetworkPolicy and CiliumClusterwideNetworkPolicy: endpoints, CIDRs, entities, ports, ICMP, deny rules, `enableDefaultDeny` |
| Calico | NetworkPolicy, GlobalNetworkPolicy, tiers, order, Allow, Deny, Pass, the selector language, network sets |
| `terraform show -json` | AWS security groups and their rules, network ACLs, route tables, gateways, instances, load balancers, RDS, ElastiCache |

**What it cannot see:** a condition it does not know (`-m string`, a DNS name in a Cilium policy, HTTP rules) may or may not match. Where the answer
depends on it, neither `reachable` nor `blocked` holds: the assertion fails, and `unknown` names the condition. Packets of state RELATED, fragments, tunnels, IP options and policy routing are not part of the model.
A `reachable` assertion expects TCP and UDP clients to use source ports 32768 to 65535. OSPF and BGP are computed as they are after everything
has settled. A Kubernetes network plugin that ignores policies will still ignore them.
Policies for nodes, and Calico policies that select by service account, are not read; a `not-read` finding names each. Among cluster-wide, Cilium and Calico rules it does not look for
ones that never match.

## Use

```
netoracle eval FILE...                  check; several files make one network
netoracle diff OLD NEW                  what a change opens and closes
netoracle trace FILE... --packet "tcp 10.0.1.50 10.0.2.20 5432"
netoracle trace FILE... --packet @LIST   many packets, one in each line of LIST
netoracle render FILE... -o net.png     draw it, as .svg or .png; --diff OLD NEW draws a change
netoracle serve                         the web page, on this computer
netoracle spec                          the language and the JSON output
```

**In CI or before applying a change:** `--strict` exits with code 3 when something is wrong, `--json` prints one JSON object. `eval --format github` shows what is wrong as
notes on the lines of a pull request in GitHub Actions, and `--format sarif` writes it for code scanning.

```
iptables-save > now.v4
netoracle diff --strict now.v4 new.v4 && iptables-restore new.v4
```

**For AI agents:** `claude mcp add netoracle -- /path/to/netoracle mcp`. Tools: `spec`, `verify`, `diff` and `render`; together they take 411 tokens of
context, and the language 709 (counted with `o200k_base`). [skills/netoracle/SKILL.md](skills/netoracle/SKILL.md) tells an agent how to use them.
A configuration is sent once: `verify` gives it an id, and `{"config": "@1", "change": "-old line\n+new line"}` tries a change, or several at once, and answers
with only what is different. `packets` follows single packets hop by hop.

**On a website:** put the folder `web` on any static host. Files are checked in the browser.
The local server reports its app name, version, and readiness at `GET /health`.

**In JavaScript:** `import { verify, diff, render } from 'netoracle'` with the npm package from the releases.

## Build

`bash build.sh` with Rust, the `wasm32-unknown-unknown` target and `wasm-bindgen-cli` 0.2.130. `cargo test` runs the tests, `node tests/web.mjs` compares the
program with the WASM. The parts are `net-core` (the model), `net-parse`, `net-verify` (routes, packet sets, checks), `net-render`, `net-cli` and `net-wasm`.
Packet sets are binary decision diagrams from [relib-bdd](https://crates.io/crates/relib-bdd), over the addresses, ports, protocol, connection state
and interface.

## How well it works

- 73 small networks in `fixtures/` were worked out by hand from the documentation of the protocols and tools. All of them get the expected answer.
- A second, simple program in `crates/net-verify/tests/oracle.rs` sends single packets through random networks with filters, NAT and routes.
  In 20,000 networks and about 2.4 million packets, it and the packet sets never disagreed. (`ORACLE_ROUNDS=20000 cargo test --release -p netoracle-verify`)
- The program, the WASM and the npm package give the same answers on all fixtures and examples.
- Both of these could share a wrong idea of what a rule means, so CI also asks Linux: `tests/firewall.py` loads random rules into the kernel with `nft`, `iptables`,
  `ip6tables` and the older `iptables-legacy`, sends real packets through it, and compares where each one comes out and how it was translated.
  Its first complete run found two mistakes that both solvers shared, in nftables rules about IPv4 and IPv6 in one table. They are corrected, and 69,360 packets then gave no difference.

It has not been compared with real routers, with Kubernetes network plugins (Cilium and Calico included: their rules follow the official definitions), with AWS or with Batfish. The kernel test covers the first packet of a connection, not the replies. If it is wrong about one of your configurations, please [send it](CONTRIBUTING.md).

## Benchmarks

Medians on Windows 11 with a Ryzen 5 2600. "Program" is a whole run of the command line, with starting up and reading the file. "WASM" is
the browser version, already loaded, in Node 24.

| | Program | WASM |
|---|---:|---:|
| Start up, and print the language | 13.5 ms |  |
| Office: 1 firewall, 4 assertions | 18.2 ms | 4.7 ms |
| iptables, 100 rules | 23.0 ms | 9.6 ms |
| iptables, 1,000 rules | 105.9 ms | 109.0 ms |
| iptables, 5,000 rules | 532.1 ms | 655.9 ms |
| iptables, 1,000 rules, one more: what changes? | 267.1 ms | 297.5 ms |
| OSPF ring, 10 routers, 20 assertions | 39.9 ms | 31.0 ms |
| OSPF ring, 50 routers, 100 assertions | 775.0 ms | 833.1 ms |
| Kubernetes, 49 policies | 25.7 ms | 11.9 ms |
| Size on disk (Windows) | 1.84 MiB | 0.91 MiB, 315 KiB compressed |

Run `node bench/bench.mjs` after building. It also checks that no result has changed; every sample is in `bench/results.json`. The networks are made by
`bench/inputs.mjs`. The rules are random hosts and small networks, which is hard on this method: rules for ranges and ports go quicker.

## License

MIT. The pictures contain a part of the font Roboto, under the Apache License 2.0 (see [docs/ROBOTO.md](docs/ROBOTO.md)). To help, see
[CONTRIBUTING.md](CONTRIBUTING.md).
