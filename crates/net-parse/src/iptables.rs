//! `iptables-save` and `ip6tables-save`.

use crate::{ParseError, check_jumps, err};
use net_core::*;
use std::collections::BTreeMap;

pub fn parse(net: &mut Network, node: usize, file: &str, text: &str) -> Result<(), Vec<ParseError>> {
    let mut errors = vec![];
    let v6 = text.contains("ip6tables") || text.lines().any(|l| l.contains("::/") || l.contains("ipv6-icmp"));
    let mut table = String::from("filter");
    let first = net.chains.len();
    let host = net.nodes[node].name.clone();
    let mut at: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut chain = |net: &mut Network, table: &str, name: &str, line: u32| -> usize {
        *at.entry((table.into(), name.into())).or_insert_with(|| {
            net.chains.push(Chain {
                name: name.into(),
                scope: format!("{host}/{table}"),
                rules: vec![],
                policy: None,
                stateful: false,
                additive: false,
                v6: Some(v6),
                file: file.into(),
                line,
            });
            net.chains.len() - 1
        })
    };
    for (i, raw) in text.lines().enumerate() {
        let line = i as u32 + 1;
        let l = raw.trim();
        // Counters: [12:3456] -A ...
        let l = if l.starts_with('[') { l.split_once(']').map_or(l, |x| x.1.trim()) } else { l };
        let l = l.strip_prefix("iptables ").or(l.strip_prefix("ip6tables ")).unwrap_or(l);
        if l.is_empty() || l.starts_with('#') || l == "COMMIT" {
            continue;
        }
        if let Some(t) = l.strip_prefix('*') {
            table = t.trim().into();
            continue;
        }
        if let Some(c) = l.strip_prefix(':') {
            let mut w = c.split_whitespace();
            let (name, policy) = (w.next().unwrap_or(""), w.next().unwrap_or("-"));
            let c = chain(net, &table, name, line);
            net.chains[c].policy = policy_of(policy);
            continue;
        }
        let words = match words(l) {
            Ok(w) => w,
            Err(e) => {
                errors.push(err(file, line, e));
                continue;
            }
        };
        let mut w = words.iter().map(String::as_str).peekable();
        let mut tbl = table.clone();
        if w.peek() == Some(&"-t") {
            w.next();
            tbl = w.next().unwrap_or("filter").into();
        }
        match w.next() {
            Some("-P") => {
                let (name, p) = (w.next().unwrap_or(""), w.next().unwrap_or(""));
                let c = chain(net, &tbl, name, line);
                net.chains[c].policy = policy_of(p);
            }
            Some("-N") => {
                chain(net, &tbl, w.next().unwrap_or(""), line);
            }
            Some("-A") => {
                let name = w.next().unwrap_or("").to_string();
                let c = chain(net, &tbl, &name, line);
                match rule(&mut w) {
                    Ok((conds, action)) => {
                        let id = format!("{name}#{}", net.chains[c].rules.len() + 1);
                        net.chains[c].rules.push(Rule { id, line, text: l.into(), conds, action });
                    }
                    Err(e) => errors.push(err(file, line, e)),
                }
            }
            _ => errors.push(err(file, line, format!("cannot read `{l}` as an iptables-save line"))),
        }
    }
    errors.extend(check_jumps(net, first, file));
    // The order in which Linux visits the tables.
    for t in ["raw", "mangle", "nat", "filter", "security"] {
        for (hook, list) in [("PREROUTING", 0), ("INPUT", 1), ("FORWARD", 2), ("OUTPUT", 3), ("POSTROUTING", 4)] {
            let Some(&c) = at.get(&(t.to_string(), hook.to_string())) else { continue };
            // Destination rewriting of a device's own packets, and source rewriting on input, are not modelled.
            if t == "nat" && (list == 1 || list == 3) {
                continue;
            }
            let h = &mut net.nodes[node].hooks;
            [&mut h.prerouting, &mut h.input, &mut h.forward, &mut h.output, &mut h.postrouting][list].push(c);
            if net.chains[c].policy.is_none() {
                net.chains[c].policy = Some(Action::Accept);
            }
        }
    }
    if errors.is_empty() { Ok(()) } else { Err(errors) }
}

fn policy_of(p: &str) -> Option<Action> {
    match p {
        "ACCEPT" => Some(Action::Accept),
        "DROP" => Some(Action::Drop),
        "REJECT" => Some(Action::Reject),
        _ => None,
    }
}

/// Splits a line at spaces, keeping quoted text together.
fn words(l: &str) -> Result<Vec<String>, String> {
    let mut out = vec![];
    let mut cur: Option<String> = None;
    let mut quote = None;
    let mut it = l.chars();
    while let Some(c) = it.next() {
        match (quote, c) {
            (_, '\\') if quote != Some('\'') => cur.get_or_insert_default().extend(it.next()),
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => cur.get_or_insert_default().push(c),
            (None, '"' | '\'') => {
                quote = Some(c);
                cur.get_or_insert_default();
            }
            (None, c) if c.is_whitespace() => out.extend(cur.take()),
            (None, c) => cur.get_or_insert_default().push(c),
        }
    }
    if quote.is_some() {
        return Err("a quote is not closed".into());
    }
    out.extend(cur);
    Ok(out)
}

fn nets(s: &str) -> Result<Vec<IpNet>, String> {
    s.split(',').map(|a| parse_net(a).ok_or_else(|| format!("`{a}` is not an address"))).collect()
}

fn ports(s: &str) -> Result<Vec<(u16, u16)>, String> {
    let named = |p: &str| match p {
        "ssh" => Some((22, 22)),
        "http" => Some((80, 80)),
        "https" => Some((443, 443)),
        "domain" => Some((53, 53)),
        _ => parse_ports(p),
    };
    s.split(',').map(|p| named(p).ok_or_else(|| format!("`{p}` is not a port"))).collect()
}

type Target = (Vec<IpNet>, Option<(u16, u16)>);

fn target(s: &str) -> Result<Target, String> {
    let bad = || format!("`{s}` is not an address to translate to");
    // 10.0.0.1, 10.0.0.1:80, 10.0.0.1-10.0.0.9:80-90, [::1]:80, :80
    let (addr, port) = if let Some(r) = s.strip_prefix('[') {
        let (a, p) = r.split_once(']').ok_or_else(bad)?;
        (a, p.strip_prefix(':'))
    } else if s.matches(':').count() == 1 {
        let (a, p) = s.split_once(':').ok_or_else(bad)?;
        (a, Some(p))
    } else {
        (s, None)
    };
    let port = port.map(|p| parse_ports(p.split('/').next().unwrap_or(p)).ok_or_else(bad)).transpose()?;
    let addr = match addr.split_once('-') {
        _ if addr.is_empty() => vec![],
        Some((a, b)) => range_nets(a.parse().map_err(|_| bad())?, b.parse().map_err(|_| bad())?).ok_or_else(bad)?,
        None => vec![parse_net(addr).ok_or_else(bad)?],
    };
    Ok((addr, port))
}

/// Matches that never change which packets are accepted.
const HARMLESS: &[&str] =
    &["--comment", "--log-prefix", "--log-level", "--reject-with", "--ctdir", "--nflog-prefix", "--nflog-group"];

fn rule<'a>(w: &mut std::iter::Peekable<impl Iterator<Item = &'a str>>) -> Result<(Vec<Cond>, Action), String> {
    let mut conds = vec![];
    let mut action = Action::Continue;
    let mut neg = false;
    let (mut to, mut to_ports, mut goto) = (None, None, false);
    let mut target_name = String::new();
    while let Some(o) = w.next() {
        if o == "!" {
            neg = true;
            continue;
        }
        let mut val = || w.next().ok_or_else(|| format!("{o} needs a value"));
        match o {
            "-s" | "--source" => conds.push(Cond::Src(nets(val()?)?, neg)),
            "-d" | "--destination" => conds.push(Cond::Dst(nets(val()?)?, neg)),
            "-p" | "--protocol" => {
                let p = val()?;
                if p != "all" && p != "0" {
                    conds.push(Cond::Proto(vec![proto_number(p).ok_or_else(|| format!("unknown protocol {p}"))?], neg));
                }
            }
            "-i" | "--in-interface" => conds.push(Cond::Iif(vec![val()?.into()], neg)),
            "-o" | "--out-interface" => conds.push(Cond::Oif(vec![val()?.into()], neg)),
            "--sport" | "--source-port" | "--sports" | "--source-ports" => conds.push(Cond::Sport(ports(val()?)?, neg)),
            "--dport" | "--destination-port" | "--dports" | "--destination-ports" => conds.push(Cond::Dport(ports(val()?)?, neg)),
            "--ctstate" | "--state" => {
                let l = val()?;
                let has = |s: &[&str]| l.split(',').any(|x| s.contains(&x));
                let (new, established) = (has(&["NEW", "UNTRACKED"]), has(&["ESTABLISHED"]));
                if l == "DNAT" || l == "SNAT" {
                    conds.push(Cond::Translated { dst: l == "DNAT", neg });
                } else if l.split(',').any(|x| x == "DNAT" || x == "SNAT") {
                    conds.push(Cond::Unknown(format!("--ctstate {l}")));
                } else {
                    // INVALID packets belong to no connection, and RELATED ones to another connection. Neither are in this model.
                    conds.push(Cond::State { new: new != neg, established: established != neg });
                }
            }
            "--icmp-type" | "--icmpv6-type" => {
                let t = val()?;
                let n = match t.split('/').next().unwrap_or(t) {
                    "any" => None,
                    "echo-request" => Some(if o == "--icmp-type" { 8 } else { 128 }),
                    "echo-reply" => Some(if o == "--icmp-type" { 0 } else { 129 }),
                    n => Some(n.parse::<u16>().map_err(|_| format!("unknown ICMP type {t}"))?),
                };
                // The type is kept where other protocols have the destination port.
                conds.extend(n.map(|n| Cond::Dport(vec![(n, n)], neg)));
            }
            "--src-range" | "--dst-range" => {
                let r = val()?;
                let l = r.split_once('-').and_then(|(a, b)| range_nets(a.parse().ok()?, b.parse().ok()?));
                let l = l.ok_or_else(|| format!("`{r}` is not a range"))?;
                conds.push(if o == "--src-range" { Cond::Src(l, neg) } else { Cond::Dst(l, neg) });
            }
            "--src-type" | "--dst-type" => match val()? {
                "LOCAL" => conds.push(if o == "--src-type" { Cond::SrcLocal(neg) } else { Cond::DstLocal(neg) }),
                t => conds.push(Cond::Unknown(format!("{o} {t}"))),
            },
            "--syn" => conds.push(Cond::State { new: !neg, established: neg }),
            "--tcp-flags" => {
                let (m, f) = (val()?, w.next().ok_or("--tcp-flags needs two values")?);
                if f == "SYN" && m.split(',').any(|x| x == "SYN") && m.contains("ACK") {
                    conds.push(Cond::State { new: !neg, established: neg });
                } else {
                    conds.push(Cond::Unknown(format!("--tcp-flags {m} {f}")));
                }
            }
            "-m" | "--match" => match val()? {
                // Matches whose options are read above, or that have none that matter.
                "tcp" | "udp" | "icmp" | "icmp6" | "multiport" | "conntrack" | "state" | "comment" | "iprange" | "addrtype" => {}
                m => conds.push(Cond::Unknown(format!("-m {m}"))),
            },
            "-j" | "--jump" | "-g" | "--goto" => {
                goto = o == "-g" || o == "--goto";
                target_name = val()?.into();
            }
            "--to-destination" | "--to-source" => to = Some(target(val()?)?),
            "--to-ports" | "--to-port" => to_ports = Some(parse_ports(val()?).ok_or("bad --to-ports")?),
            "-c" => {
                val()?;
                w.next();
            }
            "--random" | "--random-fully" | "--persistent" | "-4" | "-6" | "-f" => {}
            o if HARMLESS.contains(&o) => {
                val()?;
            }
            o if o.starts_with("--") => {
                // An option of a match we do not know. Its values run up to the next option.
                while w.peek().is_some_and(|x| !x.starts_with('-') && *x != "!") {
                    w.next();
                }
                if !conds.iter().any(|c| matches!(c, Cond::Unknown(_))) && target_name.is_empty() {
                    conds.push(Cond::Unknown(o.into()));
                }
            }
            o => return Err(format!("unknown option {o}")),
        }
        neg = false;
    }
    if !target_name.is_empty() {
        let need = || to.clone().ok_or_else(|| format!("{target_name} needs an address"));
        action = match target_name.as_str() {
            "ACCEPT" => Action::Accept,
            "DROP" => Action::Drop,
            "REJECT" => Action::Reject,
            "RETURN" => Action::Return,
            "DNAT" => {
                let (n, p) = need()?;
                Action::Dnat(n, p)
            }
            "SNAT" => {
                let (n, p) = need()?;
                Action::Snat(n, p)
            }
            "MASQUERADE" => Action::Masquerade,
            "REDIRECT" => Action::Redirect(to_ports),
            "LOG" | "NFLOG" | "ULOG" | "MARK" | "CONNMARK" | "CT" | "TCPMSS" | "NOTRACK" | "CHECKSUM" | "TRACE" | "TOS"
            | "DSCP" | "CLASSIFY" | "AUDIT" | "SET" => Action::Continue,
            c if goto => Action::Goto(c.into()),
            c => Action::Jump(c.into()),
        };
    }
    Ok((conds, action))
}
