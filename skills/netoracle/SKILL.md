---
name: netoracle
description: Verify firewall, routing, Kubernetes, Cilium and Calico network policy and Terraform security group changes for every possible packet before applying them. Use before editing or applying iptables, nftables, NetworkPolicy, AWS security group, OSPF, BGP or NAT configuration, or when asked what can reach what.
---

# netoracle

Works through the command line, or through the MCP tools `spec`, `verify`, `diff` and `render` with the same behaviour.

1. Get the configuration in use: `iptables-save`, `nft list ruleset`, the policy YAML, or `terraform show -json`. Keep it as `old`.
2. Run `netoracle spec` once. It is short and has the whole language and the JSON output.
3. If the question is about a network and not only about one rule file, describe the network in net-pipe and pull the real rules in with `| iptables FILE`.
   Write an assertion for everything that must work and everything that must stay closed.
4. Make the change in a copy, never in place. Then run `netoracle diff --strict --json old new`.
5. Exit code 0: apply it. Exit code 3: read `newly_allowed` (`outside: true` first), `newly_blocked`, `broken` and `new_findings`. Correct the copy and go back
   to step 4, or drop the copy and keep the old configuration. Never apply a change that gave 3 without telling the user which packets it opens or closes.
6. Exit code 2: the input could not be read. The message has the line and what was expected.

With MCP, send a configuration once. `verify` gives it an `id` such as `@1`, which `verify`, `diff` and `render` take in place of the text:

- `verify {config: "@1", change: "-old line\n+new line"}` tries a change and returns only what it opens, closes and breaks, with an id of its own. Nothing is written to disk.
- Several changes with a line `===` between them are tried in one call. Compare the results, then make the best one in the file.
- `verify {config: "@1", packets: "tcp SRC DST PORT\n..."}` follows packets hop by hop, one per line.

- `eval --strict --json FILE...` checks one state. Each failed assertion has a `packet` that proves it, a `rule` with its line, and a `fix`.
- An assertion with `unknown` is neither proved nor refuted: it depends on the condition named there, such as a DNS name. Say so to the user; do not call it safe.
- In GitHub Actions `eval --strict --format github FILE...` puts what is wrong on the lines of the pull request.
- `trace FILE... --packet "tcp SRC DST PORT"` shows one packet hop by hop, and `--packet @FILE` a list of them.
- `render FILE... -o net.png` draws it for the user: green allowed, red exposed, amber blocked.
- Do not weaken or delete an assertion to make a check pass. Ask the user when an assertion and the task contradict each other.
