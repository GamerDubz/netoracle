//! What `nft list ruleset` prints.

use crate::{ParseError, check_jumps, err};
use net_core::*;
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq)]
struct Tok {
    s: String,
    line: u32,
    quoted: bool,
}

fn tokens(text: &str) -> Vec<Tok> {
    let mut out: Vec<Tok> = vec![];
    for (i, l) in text.lines().enumerate() {
        let line = i as u32 + 1;
        let mut it = l.chars().peekable();
        let mut cur = String::new();
        let mut push = |s: &mut String| {
            if !s.is_empty() {
                out.push(Tok { s: std::mem::take(s), line, quoted: false });
            }
        };
        let mut quoted = vec![];
        while let Some(c) = it.next() {
            match c {
                '#' => break,
                '"' => {
                    push(&mut cur);
                    let s: String = it.by_ref().take_while(|c| *c != '"').collect();
                    // Marked now, moved into place below.
                    quoted.push(s.clone());
                    cur = format!("\u{1}{}", quoted.len() - 1);
                    push(&mut cur);
                }
                '{' | '}' | ';' | ',' => {
                    push(&mut cur);
                    cur.push(c);
                    push(&mut cur);
                }
                '!' if it.peek() == Some(&'=') => {
                    it.next();
                    push(&mut cur);
                    cur.push_str("!=");
                    push(&mut cur);
                }
                c if c.is_whitespace() => push(&mut cur),
                c => cur.push(c),
            }
        }
        push(&mut cur);
        for t in out.iter_mut().filter(|t| t.line == line) {
            if let Some(i) = t.s.strip_prefix('\u{1}').and_then(|i| i.parse::<usize>().ok()) {
                *t = Tok { s: quoted[i].clone(), line, quoted: true };
            }
        }
        // A rule ends with its line.
        out.push(Tok { s: "\n".into(), line, quoted: false });
    }
    out
}

struct P<'a> {
    t: Vec<Tok>,
    i: usize,
    file: &'a str,
    sets: BTreeMap<(String, String), Vec<String>>,
}

type Res<T> = Result<T, ParseError>;

impl P<'_> {
    fn peek(&self) -> &str {
        self.t.get(self.i).map_or("", |t| if t.quoted { "\"" } else { &t.s })
    }
    fn line(&self) -> u32 {
        self.t.get(self.i.min(self.t.len().saturating_sub(1))).map_or(0, |t| t.line)
    }
    fn next(&mut self) -> String {
        self.i += 1;
        self.t.get(self.i - 1).map_or(String::new(), |t| t.s.clone())
    }
    fn skip_lines(&mut self) {
        while matches!(self.peek(), "\n" | ";") {
            self.i += 1;
        }
    }
    fn fail<T>(&self, m: impl Into<String>) -> Res<T> {
        Err(err(self.file, self.line(), m))
    }
    fn expect(&mut self, s: &str) -> Res<()> {
        while self.peek() == "\n" && s != "\n" {
            self.i += 1;
        }
        if self.peek() == s {
            self.i += 1;
            return Ok(());
        }
        self.fail(format!("expected `{s}`, found `{}`", self.peek()))
    }
    /// Skips a block whose `{` was just read.
    fn skip_block(&mut self) {
        let mut depth = 1;
        while depth > 0 && self.i < self.t.len() {
            match self.next().as_str() {
                "{" => depth += 1,
                "}" => depth -= 1,
                _ => {}
            }
        }
    }
    /// One value, `{ a, b }` or `@set`, as a list.
    fn values(&mut self, table: &str) -> Res<Vec<String>> {
        if self.peek() == "{" {
            self.next();
            let mut out = vec![];
            loop {
                match self.next().as_str() {
                    "}" => return Ok(out),
                    "" => return self.fail("a `{` is not closed"),
                    "," | "\n" => {}
                    v => out.push(v.to_string()),
                }
            }
        }
        let v = self.next();
        if let Some(s) = v.strip_prefix('@') {
            return match self.sets.get(&(table.into(), s.into())) {
                Some(l) => Ok(l.clone()),
                None => self.fail(format!("the set {s} does not exist")),
            };
        }
        Ok(vec![v])
    }
}

pub fn parse(net: &mut Network, node: usize, file: &str, text: &str) -> Result<(), Vec<ParseError>> {
    let first = net.chains.len();
    let mut p = P { t: tokens(text), i: 0, file, sets: BTreeMap::new() };
    let mut hooks: Vec<(usize, i64, usize)> = vec![];
    ruleset(net, node, &mut p, &mut hooks).map_err(|e| vec![e])?;
    hooks.sort_by_key(|h| (h.0, h.1));
    for (hook, _, c) in hooks {
        let h = &mut net.nodes[node].hooks;
        [&mut h.prerouting, &mut h.input, &mut h.forward, &mut h.output, &mut h.postrouting][hook].push(c);
    }
    let e = check_jumps(net, first, file);
    if e.is_empty() { Ok(()) } else { Err(e) }
}

fn ruleset(net: &mut Network, node: usize, p: &mut P, hooks: &mut Vec<(usize, i64, usize)>) -> Res<()> {
    let host = net.nodes[node].name.clone();
    loop {
        p.skip_lines();
        match p.next().as_str() {
            "" => return Ok(()),
            "flush" | "delete" | "add" if p.peek() != "table" => {
                while !matches!(p.peek(), "\n" | "") {
                    p.next();
                }
            }
            "flush" | "delete" | "add" => {
                while !matches!(p.peek(), "\n" | "") {
                    p.next();
                }
            }
            "table" => {
                let mut family = p.next();
                let name = if p.peek() == "{" { std::mem::replace(&mut family, "ip".into()) } else { p.next() };
                p.expect("{")?;
                let table = format!("{family} {name}");
                let known = matches!(family.as_str(), "ip" | "ip6" | "inet");
                table_body(net, p, hooks, &host, &family, &table, known)?;
            }
            t => {
                p.i -= 1;
                return p.fail(format!("expected `table`, found `{t}`"));
            }
        }
    }
}

fn table_body(
    net: &mut Network,
    p: &mut P,
    hooks: &mut Vec<(usize, i64, usize)>,
    host: &str,
    family: &str,
    table: &str,
    known: bool,
) -> Res<()> {
    if !known {
        p.skip_block();
        return Ok(());
    }
    // Sets may be listed after the chains that use them, so read them first.
    let start = p.i;
    let mut depth = 1;
    while depth > 0 && p.i < p.t.len() {
        let t = p.next();
        match t.as_str() {
            "{" => depth += 1,
            "}" => depth -= 1,
            "set" if depth == 1 => {
                let name = p.next();
                p.expect("{")?;
                let mut elems = vec![];
                loop {
                    match p.next().as_str() {
                        "}" => break,
                        "" => return p.fail("a set is not closed"),
                        "elements" => {
                            p.expect("=")?;
                            elems = p.values(table)?;
                        }
                        _ => {}
                    }
                }
                // Drop what follows an element, such as `timeout 1h` or `counter`.
                p.sets.insert((table.into(), name), elems);
            }
            _ => {}
        }
    }
    p.i = start;
    loop {
        p.skip_lines();
        let line = p.line();
        match p.next().as_str() {
            "}" => return Ok(()),
            "" => return p.fail("a table is not closed"),
            "chain" => {
                let name = p.next();
                p.expect("{")?;
                let v6 = match family {
                    "ip" => Some(false),
                    "ip6" => Some(true),
                    _ => None,
                };
                net.chains.push(Chain {
                    name,
                    scope: format!("{host}/{table}"),
                    rules: vec![],
                    policy: None,
                    stateful: false,
                    additive: false,
                    v6,
                    file: p.file.into(),
                    line,
                });
                let c = net.chains.len() - 1;
                chain_body(net, p, hooks, table, c)?;
            }
            "set" | "map" | "flowtable" | "ct" | "limit" | "counter" | "quota" => {
                while !matches!(p.peek(), "{" | "\n" | "") {
                    p.next();
                }
                if p.peek() == "{" {
                    p.next();
                    p.skip_block();
                }
            }
            "flags" | "comment" => {
                while !matches!(p.peek(), "\n" | "" | ";") {
                    p.next();
                }
            }
            t => {
                p.i -= 1;
                return p.fail(format!("`{t}` is not known inside a table"));
            }
        }
    }
}

fn chain_body(net: &mut Network, p: &mut P, hooks: &mut Vec<(usize, i64, usize)>, table: &str, c: usize) -> Res<()> {
    loop {
        p.skip_lines();
        match p.peek() {
            "}" => {
                p.next();
                return Ok(());
            }
            "" => return p.fail("a chain is not closed"),
            "type" => {
                let (mut kind, mut hook, mut prio) = (String::new(), None, 0);
                while !matches!(p.peek(), "\n" | ";" | "") {
                    match p.next().as_str() {
                        "type" => kind = p.next(),
                        "hook" => {
                            let h = p.next();
                            hook = ["prerouting", "input", "forward", "output", "postrouting"].iter().position(|x| *x == h);
                            if hook.is_none() && h != "ingress" {
                                return p.fail(format!("unknown hook {h}"));
                            }
                        }
                        "priority" => {
                            let v = p.next();
                            let base = |s: &str| match s {
                                "raw" => Some(-300),
                                "mangle" => Some(-150),
                                "dstnat" => Some(-100),
                                "filter" => Some(0),
                                "security" => Some(50),
                                "srcnat" => Some(100),
                                n => n.parse::<i64>().ok(),
                            };
                            prio = base(&v).unwrap_or(0);
                            if matches!(p.peek(), "+" | "-") {
                                let sign = if p.next() == "-" { -1 } else { 1 };
                                prio += sign * p.next().parse::<i64>().unwrap_or(0);
                            }
                        }
                        _ => {}
                    }
                }
                net.chains[c].policy = Some(Action::Accept);
                // Rewriting of a device's own packets, and on input, is not modelled.
                if let Some(h) = hook.filter(|h| kind != "nat" || *h == 0 || *h == 4) {
                    hooks.push((h, prio, c));
                }
            }
            "policy" => {
                p.next();
                net.chains[c].policy = Some(if p.next() == "drop" { Action::Drop } else { Action::Accept });
            }
            "comment" => {
                p.next();
                p.next();
            }
            _ => {
                let from = p.i;
                let line = p.line();
                let rules = rule(p, table)?;
                let text: Vec<String> = p.t[from..p.i]
                    .iter()
                    .filter(|t| t.s != "\n")
                    .map(|t| if t.quoted { format!("\"{}\"", t.s) } else { t.s.clone() })
                    .collect();
                let text = text.join(" ").replace(" ,", ",");
                let n = net.chains[c].rules.iter().map(|r| r.line).collect::<std::collections::BTreeSet<_>>().len() + 1;
                let many = rules.len() > 1;
                for (k, (conds, action)) in rules.into_iter().enumerate() {
                    let id = format!("{}#{n}{}", net.chains[c].name, if many { format!(".{}", k + 1) } else { String::new() });
                    net.chains[c].rules.push(Rule { id, line, text: text.clone(), conds, action });
                }
            }
        }
    }
}

fn port_name(s: &str) -> Option<(u16, u16)> {
    Some(match s {
        "ssh" => (22, 22),
        "domain" => (53, 53),
        "http" => (80, 80),
        "https" => (443, 443),
        "ntp" => (123, 123),
        "bootps" => (67, 67),
        "bootpc" => (68, 68),
        s => return parse_ports(s),
    })
}

/// Packets of `ip` or `ip6`.
fn family(name: &str) -> Cond {
    let all = if name == "ip6" { IpNet::V6(Default::default()) } else { IpNet::V4(Default::default()) };
    Cond::Src(vec![all], false)
}

/// Makes a condition out of a field and its values. `None` when the field is not one we model.
fn cond(field: &[&str], v: &[String], neg: bool) -> Result<Option<Cond>, String> {
    let nets = || -> Result<Vec<IpNet>, String> {
        let mut out = vec![];
        for a in v {
            match a.split_once('-') {
                Some((x, y)) => out.extend(
                    x.parse().ok().zip(y.parse().ok()).and_then(|(x, y)| range_nets(x, y)).ok_or(format!("bad range {a}"))?,
                ),
                None => out.push(parse_net(a).ok_or_else(|| format!("`{a}` is not an address"))?),
            }
        }
        Ok(out)
    };
    let ports = || v.iter().map(|p| port_name(p).ok_or_else(|| format!("`{p}` is not a port"))).collect::<Result<Vec<_>, _>>();
    let protos =
        || v.iter().map(|p| proto_number(p).ok_or_else(|| format!("unknown protocol {p}"))).collect::<Result<Vec<_>, _>>();
    let names = || v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    Ok(Some(match field {
        ["ip" | "ip6", "saddr"] => Cond::Src(nets()?, neg),
        ["ip" | "ip6", "daddr"] => Cond::Dst(nets()?, neg),
        ["tcp" | "udp" | "th" | "sctp", "sport"] => Cond::Sport(ports()?, neg),
        ["tcp" | "udp" | "th" | "sctp", "dport"] => Cond::Dport(ports()?, neg),
        ["ip", "protocol"] | ["ip6", "nexthdr"] | ["meta", "l4proto"] => Cond::Proto(protos()?, neg),
        ["iif"] | ["iifname"] | ["meta", "iif" | "iifname"] => Cond::Iif(names(), neg),
        ["oif"] | ["oifname"] | ["meta", "oif" | "oifname"] => Cond::Oif(names(), neg),
        ["meta", "nfproto"] => {
            let n: &str = if v.iter().any(|x| x == "ipv6") { "::/0" } else { "0.0.0.0/0" };
            Cond::Src(vec![n.parse().map_err(|_| "bad")?], neg)
        }
        ["ct", "state"] => {
            let has = |l: &[&str]| v.iter().any(|x| l.contains(&x.as_str()));
            Cond::State { new: has(&["new", "untracked"]) != neg, established: has(&["established"]) != neg }
        }
        ["ct", "status"] if v == ["dnat"] || v == ["snat"] => Cond::Translated { dst: v == ["dnat"], neg },
        ["fib", "daddr"] if v == ["local"] => Cond::DstLocal(neg),
        ["icmp" | "icmpv6", "type"] => {
            let n = |s: &String| match (s.as_str(), field[0]) {
                ("echo-request", "icmp") => Some((8, 8)),
                ("echo-reply", "icmp") => Some((0, 0)),
                ("echo-request", _) => Some((128, 128)),
                ("echo-reply", _) => Some((129, 129)),
                ("destination-unreachable", "icmp") => Some((3, 3)),
                ("destination-unreachable", _) => Some((1, 1)),
                ("packet-too-big", _) => Some((2, 2)),
                ("time-exceeded", "icmp") => Some((11, 11)),
                ("time-exceeded", _) => Some((3, 3)),
                ("parameter-problem", "icmp") => Some((12, 12)),
                ("parameter-problem", _) => Some((4, 4)),
                ("nd-router-solicit", _) => Some((133, 133)),
                ("nd-router-advert", _) => Some((134, 134)),
                ("nd-neighbor-solicit", _) => Some((135, 135)),
                ("nd-neighbor-advert", _) => Some((136, 136)),
                (s, _) => parse_ports(s),
            };
            Cond::Dport(v.iter().map(|s| n(s).ok_or_else(|| format!("unknown ICMP type {s}"))).collect::<Result<_, _>>()?, neg)
        }
        _ => return Ok(None),
    }))
}

/// Reads one rule. A verdict map makes several.
fn rule(p: &mut P, table: &str) -> Res<Vec<(Vec<Cond>, Action)>> {
    let mut conds: Vec<Cond> = vec![];
    let mut action = Action::Continue;
    let mut spread: Vec<(Cond, Action)> = vec![];
    fn verdict(p: &mut P, w: &str) -> Option<Action> {
        Some(match w {
            "accept" => Action::Accept,
            "drop" => Action::Drop,
            "return" => Action::Return,
            "continue" => Action::Continue,
            "jump" => Action::Jump(p.next()),
            "goto" => Action::Goto(p.next()),
            "reject" => {
                if p.peek() == "with" {
                    while !matches!(p.peek(), "\n" | "" | "}" | "," | "comment") {
                        p.next();
                    }
                }
                Action::Reject
            }
            _ => return None,
        })
    }
    while !matches!(p.peek(), "\n" | "" | "}" | ";") {
        let w = p.next();
        if w == "reject" && p.peek() == "with" {
            p.next();
            // An answer of one family, or of TCP, is only given to packets of that kind; to others the rule does not apply.
            match p.peek() {
                "icmp" => conds.push(family("ip")),
                "icmpv6" => conds.push(family("ip6")),
                "tcp" => conds.push(Cond::Proto(vec![TCP], false)),
                _ => {}
            }
            while !matches!(p.peek(), "\n" | "" | "}" | ";" | "comment") {
                p.next();
            }
            action = Action::Reject;
            continue;
        }
        if let Some(a) = verdict(p, &w) {
            action = a;
            continue;
        }
        match w.as_str() {
            "counter" => {
                while matches!(p.peek(), "packets" | "bytes") {
                    p.next();
                    p.next();
                }
            }
            "log" => {
                while matches!(p.peek(), "prefix" | "level" | "flags" | "group" | "snaplen") {
                    p.next();
                    p.next();
                }
            }
            "comment" => {
                p.next();
            }
            "limit" | "quota" => {
                while !matches!(
                    p.peek(),
                    "\n" | "" | "accept" | "drop" | "reject" | "jump" | "goto" | "return" | "counter" | "log" | "}" | "comment"
                ) {
                    p.next();
                }
                conds.push(Cond::Unknown(w));
            }
            "masquerade" => {
                while matches!(p.peek(), "random" | "fully-random" | "persistent") {
                    p.next();
                }
                action = Action::Masquerade;
            }
            "redirect" | "dnat" | "snat" => {
                if matches!(p.peek(), "ip" | "ip6") {
                    p.next();
                }
                let mut nets = vec![];
                let mut port = None;
                if p.peek() == "to" {
                    p.next();
                    let v = p.next();
                    let bad = |p: &P| -> ParseError { err(p.file, p.line(), format!("cannot read the target `{v}`")) };
                    let (a, q) = if let Some(r) = v.strip_prefix('[') {
                        r.split_once(']').map(|(a, q)| (a, q.strip_prefix(':'))).ok_or_else(|| bad(p))?
                    } else if v.matches(':').count() == 1 {
                        v.split_once(':').map(|(a, q)| (a, Some(q))).ok_or_else(|| bad(p))?
                    } else {
                        (v.as_str(), None)
                    };
                    if let Some(q) = q {
                        port = Some(port_name(q).ok_or_else(|| bad(p))?);
                    }
                    if !a.is_empty() {
                        nets = match a.split_once('-') {
                            Some((x, y)) => {
                                x.parse().ok().zip(y.parse().ok()).and_then(|(x, y)| range_nets(x, y)).ok_or_else(|| bad(p))?
                            }
                            None => vec![parse_net(a).ok_or_else(|| bad(p))?],
                        };
                    }
                }
                action = match w.as_str() {
                    "redirect" => Action::Redirect(port),
                    "dnat" => Action::Dnat(nets, port),
                    _ => Action::Snat(nets, port),
                };
            }
            "meta" if matches!(p.peek(), "mark" | "priority") => {
                while !matches!(p.peek(), "\n" | "" | "accept" | "drop" | "reject" | "jump" | "goto" | "return" | "}") {
                    p.next();
                }
                conds.push(Cond::Unknown("meta".into()));
            }
            _ => {
                let mut field = vec![w.clone()];
                if matches!(
                    w.as_str(),
                    "ip" | "ip6" | "tcp" | "udp" | "th" | "sctp" | "meta" | "ct" | "icmp" | "icmpv6" | "fib" | "ether" | "vlan"
                ) {
                    field.push(p.next());
                }
                if field[0] == "fib" {
                    // fib daddr type local
                    while !matches!(p.peek(), "type" | "\n" | "") {
                        p.next();
                    }
                    p.next();
                }
                let mut neg = false;
                if matches!(p.peek(), "!=" | "==" | "eq" | "ne") {
                    neg = matches!(p.next().as_str(), "!=" | "ne");
                }
                let f: Vec<&str> = field.iter().map(String::as_str).collect();
                // `tcp dport` implies the protocol.
                let implied = match f[..] {
                    ["tcp", _] => Some(TCP),
                    ["udp", _] => Some(UDP),
                    ["sctp", _] => Some(132),
                    ["icmp", _] => Some(ICMP),
                    ["icmpv6", _] => Some(ICMP6),
                    _ => None,
                };
                conds.extend(implied.map(|x| Cond::Proto(vec![x], false)));
                // So does `ip6 saddr` imply IPv6. An address that must match says so itself.
                if matches!(f[0], "ip" | "ip6") && (neg || !matches!(f[1], "saddr" | "daddr")) {
                    conds.push(family(f[0]));
                }
                if p.peek() == "vmap" {
                    p.next();
                    if p.peek() != "{" {
                        return p.fail("named verdict maps are not supported");
                    }
                    p.next();
                    loop {
                        while matches!(p.peek(), "," | "\n") {
                            p.next();
                        }
                        if p.peek() == "}" {
                            p.next();
                            break;
                        }
                        let v = p.next();
                        p.expect(":")?;
                        let w = p.next();
                        let Some(a) = verdict(p, &w) else { return p.fail(format!("`{w}` is not a verdict")) };
                        match cond(&f, &[v], neg) {
                            Ok(Some(c)) => spread.push((c, a)),
                            Ok(None) => return p.fail(format!("verdict maps on `{}` are not supported", field.join(" "))),
                            Err(e) => return p.fail(e),
                        }
                    }
                    continue;
                }
                let v = p.values(table)?;
                // `established,related` without braces.
                let mut v = v;
                while p.peek() == "," {
                    p.next();
                    v.push(p.next());
                }
                match cond(&f, &v, neg) {
                    Ok(Some(c)) => conds.push(c),
                    Ok(None)
                        if matches!(f[0], "ether" | "vlan" | "ct" | "meta" | "ip" | "ip6" | "tcp" | "fib" | "udp" | "th") =>
                    {
                        conds.push(Cond::Unknown(field.join(" ")))
                    }
                    Ok(None) => return p.fail(format!("`{}` is not known", field.join(" "))),
                    Err(e) => return p.fail(e),
                }
            }
        }
    }
    if spread.is_empty() {
        return Ok(vec![(conds, action)]);
    }
    Ok(spread
        .into_iter()
        .map(|(c, a)| {
            let mut l = conds.clone();
            l.push(c);
            (l, a)
        })
        .collect())
}
