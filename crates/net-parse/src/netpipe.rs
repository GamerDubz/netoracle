//! net-pipe: a network in a few lines. `spec.txt` describes it.

use crate::{Loader, ParseError, err, iptables, nft};
use net_core::*;
use std::collections::BTreeMap;

struct Cx<'a> {
    file: &'a str,
    line: u32,
    services: &'a BTreeMap<String, Vec<Service>>,
}

type Res<T> = Result<T, String>;

/// A line, joined with the `|` lines that follow it, as stages with their line numbers.
struct Stmt<'a> {
    file: &'a str,
    stages: Vec<(u32, Vec<String>)>,
}

fn statements<'a>(file: &'a str, text: &str) -> Vec<Stmt<'a>> {
    let mut out: Vec<Stmt> = vec![];
    for (i, l) in text.lines().enumerate() {
        let line = i as u32 + 1;
        // A comment starts the line or follows a space.
        let l = match l.char_indices().find(|(i, c)| *c == '#' && l[..*i].chars().next_back().is_none_or(char::is_whitespace)) {
            Some((i, _)) => &l[..i],
            None => l,
        };
        let l = l.trim();
        if l.is_empty() {
            continue;
        }
        let words = |s: &str| -> Vec<String> {
            s.replace("->", " -> ").split_whitespace().map(|w| w.trim_matches('"').to_string()).collect()
        };
        let more = l.starts_with('|');
        let stages: Vec<_> = l.trim_start_matches('|').split('|').map(|s| (line, words(s))).filter(|s| !s.1.is_empty()).collect();
        match out.last_mut().filter(|_| more) {
            Some(s) => s.stages.extend(stages),
            None if !stages.is_empty() => out.push(Stmt { file, stages }),
            None => {}
        }
    }
    out
}

pub fn parse(net: &mut Network, files: &[(&str, &str)], load: Loader) -> Result<(), Vec<ParseError>> {
    let stmts: Vec<Stmt> = files.iter().flat_map(|(f, t)| statements(f, t)).collect();
    let mut errors = vec![];
    let mut services = BTreeMap::new();
    // Names first, so that the order of lines does not matter.
    for s in &stmts {
        let (line, w) = &s.stages[0];
        let r = match w[0].as_str() {
            "host" | "router" | "firewall" | "cloud" => device(net, s.file, *line, w),
            "service" => define_service(&mut services, w),
            _ => Ok(()),
        };
        if let Err(e) = r {
            errors.push(err(s.file, *line, e));
        }
    }
    // Groups may name groups that come later: go round until nothing is left.
    let mut left: Vec<(&str, u32, &Vec<String>)> =
        stmts.iter().filter(|s| s.stages[0].1[0] == "group").map(|s| (s.file, s.stages[0].0, &s.stages[0].1)).collect();
    loop {
        let before = left.len();
        let mut why = vec![];
        left.retain(|(file, line, w)| {
            let Some(name) = w.get(1) else {
                why.push(err(file, *line, "a group needs a name"));
                return true;
            };
            let l: Res<Vec<Vec<IpNet>>> =
                w[2..].iter().flat_map(|a| a.split(',')).filter(|a| !a.is_empty()).map(|a| nets_of(net, a)).collect();
            match l {
                Ok(l) => {
                    net.groups.insert(name.clone(), l.concat());
                    false
                }
                Err(e) => {
                    why.push(err(file, *line, e));
                    true
                }
            }
        });
        if left.is_empty() || left.len() == before {
            errors.extend(why);
            break;
        }
    }
    for s in &stmts {
        let word = s.stages[0].1[0].as_str();
        let device_line = matches!(word, "host" | "router" | "firewall" | "cloud");
        let mut cx = Cx { file: s.file, line: s.stages[0].0, services: &services };
        if word == "assert" {
            if let Err(e) = assertion(net, &cx, &s.stages[0].1) {
                errors.push(err(s.file, cx.line, e));
            }
            if let Some(x) = s.stages.get(1) {
                errors.push(err(s.file, x.0, "an assertion takes no `|`"));
            }
            continue;
        }
        if matches!(word, "group" | "service") {
            continue;
        }
        let node = if device_line { s.stages[0].1.get(1).and_then(|n| net.node(n)) } else { net.node(word) };
        let Some(node) = node else {
            if !device_line {
                let known = ["host", "router", "firewall", "cloud", "group", "service", "assert"];
                errors.push(err(
                    s.file,
                    cx.line,
                    format!(
                        "`{word}` is neither a keyword nor a device{}",
                        near(word, known.into_iter().chain(net.nodes.iter().map(|n| n.name.as_str())))
                    ),
                ));
            }
            continue;
        };
        let first = &s.stages[0];
        if !device_line && first.1.len() > 1 {
            errors.push(err(s.file, first.0, format!("put a `|` after {word}")));
            continue;
        }
        for (line, w) in &s.stages[1..] {
            cx.line = *line;
            match stage(net, node, &cx, w, load) {
                Ok(()) => {}
                Err(Fail::Here(e)) => errors.push(err(s.file, *line, e)),
                Err(Fail::Inside(l)) => errors.extend(l),
            }
        }
    }
    if errors.is_empty() { Ok(()) } else { Err(errors) }
}

/// `, did you mean X?` when a known name is close.
fn near<'a>(s: &str, known: impl Iterator<Item = &'a str>) -> String {
    let dist = |a: &str, b: &str| {
        let b: Vec<char> = b.chars().collect();
        let mut row: Vec<usize> = (0..=b.len()).collect();
        for (i, x) in a.chars().enumerate() {
            let mut diag = row[0];
            row[0] = i + 1;
            for (j, y) in b.iter().enumerate() {
                let n = (diag + (x != *y) as usize).min(row[j] + 1).min(row[j + 1] + 1);
                diag = std::mem::replace(&mut row[j + 1], n);
            }
        }
        row[b.len()]
    };
    match known.map(|k| (dist(s, k), k)).min() {
        Some((d, k)) if d <= 2 && d < s.len() => format!("; did you mean `{k}`?"),
        _ => String::new(),
    }
}

fn device(net: &mut Network, file: &str, line: u32, w: &[String]) -> Res<()> {
    let kind = match w[0].as_str() {
        "host" => Kind::Host,
        "cloud" => Kind::Cloud,
        _ => Kind::Router,
    };
    let name = w.get(1).ok_or_else(|| format!("{} needs a name", w[0]))?;
    if net.node(name).is_some() {
        return Err(format!("there already is a device named {name}"));
    }
    if name == "any" || parse_net(name).is_some() {
        return Err(format!("`{name}` cannot be a name"));
    }
    let mut node = Node::new(name.clone(), kind);
    node.file = file.into();
    node.line = line;
    let mut it = w[2..].iter();
    while let Some(t) = it.next() {
        match t.as_str() {
            "gw" => {
                let ip = it.next().and_then(|g| g.parse().ok()).ok_or("gw needs an address")?;
                let dst: IpNet =
                    if matches!(ip, std::net::IpAddr::V4(_)) { "0.0.0.0/0" } else { "::/0" }.parse().map_err(|_| "bad")?;
                node.routes.push(Route { dst, via: Via::Ip(ip), distance: 1, vrf: String::new(), file: file.into(), line });
            }
            "sensitive" => node.sensitive = true,
            t => {
                let (name, rest) = match t.split_once('=') {
                    Some((n, r)) => (n.to_string(), r),
                    None => (format!("eth{}", node.ifaces.len()), t),
                };
                let (addrs, seg) = match rest.split_once('@') {
                    Some((a, s)) => (a, Some(s.to_string())),
                    None => (rest, None),
                };
                let mut f = Iface::new(name, vec![]);
                for a in addrs.split(',').filter(|a| !a.is_empty()) {
                    let n = parse_net(a).ok_or_else(|| format!("`{t}` is not an interface; write NAME=10.0.0.1/24"))?;
                    if n.prefix_len() < n.max_prefix_len() - 1 && n.addr() == n.network() {
                        return Err(format!("{n} is a network, not an address in it; an interface needs its own address"));
                    }
                    f.addrs.push(n);
                }
                f.seg = seg;
                if node.iface(&f.name).is_some() {
                    return Err(format!("{} has two interfaces named {}", node.name, f.name));
                }
                node.ifaces.push(f);
            }
        }
    }
    net.nodes.push(node);
    Ok(())
}

fn services_of(t: &str) -> Option<Vec<Service>> {
    if t == "any" {
        return Some(vec![]);
    }
    let (p, ports) = match t.split_once('/') {
        Some((p, r)) => (p, Some(r)),
        None if t.bytes().all(|b| b.is_ascii_digit() || b == b',' || b == b'-') => ("tcp", Some(t)),
        None => (t, None),
    };
    let proto = if p == "any" { None } else { Some(proto_number(p).filter(|_| p.parse::<u8>().is_err() || ports.is_none())?) };
    match ports {
        None => Some(vec![Service { proto, ports: None }]),
        Some(r) => r.split(',').map(|x| Some(Service { proto, ports: Some(parse_ports(x)?) })).collect(),
    }
}

fn define_service(all: &mut BTreeMap<String, Vec<Service>>, w: &[String]) -> Res<()> {
    let name = w.get(1).ok_or("a service needs a name")?;
    let mut l = vec![];
    for t in &w[2..] {
        l.extend(services_of(t).ok_or_else(|| format!("`{t}` is not a service; write tcp/80,443 or udp/53"))?);
    }
    if l.is_empty() {
        return Err(format!("the service {name} is empty"));
    }
    all.insert(name.clone(), l);
    Ok(())
}

fn service(cx: &Cx, t: &str) -> Option<Vec<Service>> {
    cx.services.get(t).cloned().or_else(|| services_of(t))
}

/// The addresses of a device, group or CIDR.
fn nets_of(net: &Network, a: &str) -> Res<Vec<IpNet>> {
    if let Some(n) = parse_net(a) {
        return Ok(vec![n.trunc()]);
    }
    if let Some((x, y)) = a.split_once('-')
        && let (Ok(x), Ok(y)) = (x.parse(), y.parse())
    {
        return range_nets(x, y).ok_or_else(|| format!("`{a}` is not a range"));
    }
    if let Some(g) = net.groups.get(a) {
        return Ok(g.clone());
    }
    if let Some(n) = net.node(a) {
        if net.nodes[n].kind == Kind::Cloud {
            return Err(format!("{a} is a cloud, which has no fixed addresses"));
        }
        return Ok(net.nodes[n].addrs().map(|x| IpNet::from(x.addr())).collect());
    }
    let known = net.groups.keys().map(String::as_str).chain(net.nodes.iter().map(|n| n.name.as_str()));
    Err(format!("`{a}` is not a device, group or address{}", near(a, known)))
}

/// `any`, `web,10.0.0.0/8`, `!admins`; `None` for any.
fn side(net: &Network, t: &str) -> Res<Option<(Vec<IpNet>, bool)>> {
    if t == "any" {
        return Ok(None);
    }
    let (t, neg) = match t.strip_prefix('!') {
        Some(t) => (t, true),
        None => (t, false),
    };
    // A cloud stands for every public address.
    if net.node(t).is_some_and(|n| net.nodes[n].kind == Kind::Cloud) {
        return Ok(Some((private_nets(), !neg)));
    }
    let mut l = vec![];
    for a in t.split(',').filter(|a| !a.is_empty()) {
        l.extend(nets_of(net, a)?);
    }
    Ok(Some((l, neg)))
}

/// `[SERVICE] SRC -> DST [in IF] [out IF] [new|established]`. Gives the conditions of one or more rules, and what is left.
fn matching(net: &Network, node: usize, cx: &Cx, w: &[String]) -> Res<(Vec<Vec<Cond>>, Vec<String>)> {
    let mut w = w.to_vec();
    let mut services = vec![];
    while let Some(l) = w
        .first()
        .filter(|t| *t != "any" || w.get(1).is_some_and(|n| n != "->"))
        .and_then(|t| if net.node(t).is_some() { None } else { service(cx, t) })
    {
        // `any any -> x`: the first is the service.
        let was_any = w[0] == "any";
        services.extend(l);
        w.remove(0);
        if was_any {
            break;
        }
    }
    let mut base = vec![];
    if let Some(a) = w.iter().position(|t| t == "->") {
        if a != 1 || w.len() < 3 {
            return Err("write one source, `->`, and one destination; use commas for lists".into());
        }
        if let Some((l, neg)) = side(net, &w[0])? {
            base.push(Cond::Src(l, neg));
        }
        if let Some((l, neg)) = side(net, &w[2])? {
            base.push(Cond::Dst(l, neg));
        }
        w.drain(..3);
    } else if let Some(t) = w.first()
        && !matches!(t.as_str(), "in" | "out" | "new" | "established" | "to")
    {
        return Err(format!("`{t}` is not a service; write tcp/443, or SRC -> DST"));
    }
    let mut rest = vec![];
    let mut it = w.into_iter();
    while let Some(t) = it.next() {
        match t.as_str() {
            "in" | "out" => {
                let l: Vec<String> =
                    it.next().ok_or_else(|| format!("{t} needs an interface"))?.split(',').map(String::from).collect();
                for i in &l {
                    if net.nodes[node].iface(i).is_none() && !i.ends_with(['*', '+']) {
                        let known = net.nodes[node].ifaces.iter().map(|f| f.name.as_str());
                        return Err(format!("{} has no interface {i}{}", net.nodes[node].name, near(i, known)));
                    }
                }
                base.push(if t == "in" { Cond::Iif(l, false) } else { Cond::Oif(l, false) });
            }
            "new" => base.push(Cond::State { new: true, established: false }),
            "established" => base.push(Cond::State { new: false, established: true }),
            _ => {
                rest.push(t);
                rest.extend(it.by_ref());
            }
        }
    }
    Ok((spread(&services, &base), rest))
}

/// One set of conditions for each protocol.
fn spread(services: &[Service], base: &[Cond]) -> Vec<Vec<Cond>> {
    if services.is_empty() {
        return vec![base.to_vec()];
    }
    type Ports = Vec<(u16, u16)>;
    let mut by: Vec<(Option<u8>, Ports)> = vec![];
    for s in services {
        // Port numbers without a protocol are for TCP and UDP.
        let l = match (s.proto, s.ports) {
            (None, Some(_)) => vec![Some(TCP), Some(UDP)],
            (p, _) => vec![p],
        };
        for p in l {
            match by.iter_mut().find(|b| b.0 == p && b.1.is_empty() == s.ports.is_none()) {
                Some(b) => b.1.extend(s.ports),
                None => by.push((p, s.ports.into_iter().collect())),
            }
        }
    }
    by.into_iter()
        .map(|(p, ports)| {
            let mut c = base.to_vec();
            c.extend(p.map(|p| Cond::Proto(vec![p], false)));
            if !ports.is_empty() {
                c.push(Cond::Dport(ports, false));
            }
            c
        })
        .collect()
}

enum Fail {
    Here(String),
    Inside(Vec<ParseError>),
}

impl<T: Into<String>> From<T> for Fail {
    fn from(s: T) -> Self {
        Self::Here(s.into())
    }
}

fn chain_of(net: &mut Network, node: usize, name: &str, cx: &Cx) -> usize {
    let scope = net.nodes[node].name.clone();
    if let Some(c) = net.chain(&scope, name) {
        return c;
    }
    net.chains.push(Chain {
        name: name.into(),
        scope,
        rules: vec![],
        policy: Some(Action::Drop),
        stateful: true,
        additive: false,
        v6: None,
        file: cx.file.into(),
        line: cx.line,
    });
    net.chains.len() - 1
}

/// `allow MATCH`, `deny MATCH`, `default allow`, `stateless`.
fn filter(net: &mut Network, node: usize, cx: &Cx, chain: &str, w: &[String]) -> Res<usize> {
    let c = chain_of(net, node, chain, cx);
    let verb = w.first().map_or("", String::as_str);
    let action = |s: &str| match s {
        "allow" => Some(Action::Accept),
        "deny" => Some(Action::Drop),
        _ => None,
    };
    match verb {
        "default" => {
            let a = w.get(1).and_then(|a| action(a)).ok_or("write `default allow` or `default deny`")?;
            net.chains[c].policy = Some(a);
            net.chains[c].line = cx.line;
        }
        "stateless" => net.chains[c].stateful = false,
        _ => {
            let a =
                action(verb).ok_or_else(|| format!("`{verb}` is not a filter action; use allow, deny, default or stateless"))?;
            let (l, rest) = matching(net, node, cx, &w[1..])?;
            if let Some(r) = rest.first() {
                return Err(format!("`{r}` is not understood here"));
            }
            let n = net.chains[c]
                .rules
                .iter()
                .map(|r| r.id.split('.').next().map(String::from))
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                + 1;
            let many = l.len() > 1;
            for (i, conds) in l.into_iter().enumerate() {
                let id = format!("{}#{n}{}", net.chains[c].title(), if many { format!(".{}", i + 1) } else { String::new() });
                net.chains[c].rules.push(Rule { id, line: cx.line, text: w.join(" "), conds, action: a.clone() });
            }
        }
    }
    Ok(c)
}

fn redistribute(t: &str) -> Res<Redistribute> {
    let mut r = Redistribute::default();
    for x in t.split(',') {
        match x {
            "connected" => r.connected = true,
            "static" => r.statics = true,
            "ospf" => r.ospf = true,
            "bgp" => r.bgp = true,
            _ => return Err(format!("`{x}` cannot be redistributed; use connected, static, ospf or bgp")),
        }
    }
    Ok(r)
}

fn nets_list(t: Option<&String>) -> Res<Vec<IpNet>> {
    let t = t.ok_or("networks are missing")?;
    t.split(',').map(|a| parse_net(a).map(|n| n.trunc()).ok_or_else(|| format!("`{a}` is not a network"))).collect()
}

fn stage(net: &mut Network, node: usize, cx: &Cx, w: &[String], load: Loader) -> Result<(), Fail> {
    let who = net.nodes[node].name.clone();
    let arg = |i: usize, what: &str| w.get(i).cloned().ok_or_else(|| format!("{} needs {what}", w[0]));
    let iface = |net: &Network, i: &str| {
        net.nodes[node].iface(i).ok_or_else(|| {
            format!("{who} has no interface {i}{}", near(i, net.nodes[node].ifaces.iter().map(|f| f.name.as_str())))
        })
    };
    match w[0].as_str() {
        "route" => {
            let dst = arg(1, "a network")?;
            let dst = match dst.as_str() {
                "default" => "0.0.0.0/0".parse().ok(),
                d => parse_net(d),
            };
            let dst = dst.ok_or("route needs a network, like 10.0.0.0/8 or default")?.trunc();
            if w.get(2).map(String::as_str) != Some("via") {
                return Err("write `route NET via ADDRESS`".into());
            }
            let via = arg(3, "a next hop")?;
            let via = match via.as_str() {
                "null" => Via::Null,
                v => match v.parse() {
                    Ok(ip) => Via::Ip(ip),
                    Err(_) => {
                        iface(net, v)?;
                        Via::Iface(v.into())
                    }
                },
            };
            let mut r = Route { dst, via, distance: 1, vrf: String::new(), file: cx.file.into(), line: cx.line };
            for o in w[4..].chunks(2) {
                match (o[0].as_str(), o.get(1)) {
                    ("distance", Some(d)) => r.distance = d.parse().map_err(|_| "distance is 1 to 255")?,
                    ("vrf", Some(v)) => r.vrf = v.clone(),
                    (x, _) => return Err(format!("`{x}` is not known for a route").into()),
                }
            }
            net.nodes[node].routes.push(r);
        }
        "vrf" => {
            let name = arg(1, "a name")?;
            for i in arg(2, "interfaces")?.split(',') {
                let i = iface(net, i)?;
                net.nodes[node].ifaces[i].vrf = name.clone();
            }
        }
        "input" | "forward" | "output" => {
            let c = filter(net, node, cx, &w[0], &w[1..])?;
            let h = &mut net.nodes[node].hooks;
            let l = match w[0].as_str() {
                "input" => &mut h.input,
                "forward" => &mut h.forward,
                _ => &mut h.output,
            };
            if !l.contains(&c) {
                l.push(c);
            }
        }
        "acl" => {
            let i = iface(net, &arg(1, "an interface")?)?;
            let dir = arg(2, "in or out")?;
            if !matches!(dir.as_str(), "in" | "out") {
                return Err("write `acl INTERFACE in|out allow|deny ...`".into());
            }
            let c = filter(net, node, cx, &format!("{}-{dir}", w[1]), &w[3..])?;
            let f = &mut net.nodes[node].ifaces[i];
            let l = if dir == "in" { &mut f.acl_in } else { &mut f.acl_out };
            if !l.contains(&c) {
                l.push(c);
            }
        }
        "dnat" | "snat" => {
            let (l, rest) = matching(net, node, cx, &w[1..])?;
            if rest.first().map(String::as_str) != Some("to") || rest.len() != 2 {
                return Err(format!("write `{} MATCH to ADDRESS`", w[0]).into());
            }
            let to = &rest[1];
            let action = if w[0] == "snat" {
                match to.as_str() {
                    "masquerade" => Action::Masquerade,
                    t => Action::Snat(nets_of(net, t)?, None),
                }
            } else {
                // A port follows the last colon, unless the whole is an IPv6 address.
                let (a, p) = match to.rsplit_once(':') {
                    Some((a, p)) if to.parse::<std::net::Ipv6Addr>().is_err() => {
                        (a.trim_matches(['[', ']']), Some(parse_ports(p).ok_or_else(|| format!("`{p}` is not a port"))?))
                    }
                    _ => (to.as_str(), None),
                };
                Action::Dnat(nets_of(net, a)?, p)
            };
            let c = chain_of(net, node, &w[0], cx);
            net.chains[c].policy = Some(Action::Accept);
            net.chains[c].stateful = false;
            for conds in l {
                let id = format!("{who}/{}#{}", w[0], net.chains[c].rules.len() + 1);
                net.chains[c].rules.push(Rule { id, line: cx.line, text: w.join(" "), conds, action: action.clone() });
            }
            let h = &mut net.nodes[node].hooks;
            let l = if w[0] == "dnat" { &mut h.prerouting } else { &mut h.postrouting };
            if !l.contains(&c) {
                l.push(c);
            }
        }
        "ospf" => {
            net.nodes[node].ospf.get_or_insert_default();
            if w.get(1).is_some_and(|x| x == "redistribute") {
                net.nodes[node].ospf = Some(redistribute(&arg(2, "what to redistribute")?)?);
                return Ok(());
            }
            let area: u32 = arg(1, "an area number")?.parse().map_err(|_| "write `ospf AREA INTERFACE[:COST],...`")?;
            for f in arg(2, "interfaces")?.split(',') {
                let (name, cost) = f.split_once(':').unwrap_or((f, "10"));
                let cost = cost.parse().map_err(|_| format!("`{cost}` is not a cost"))?;
                let l = if name == "*" { (0..net.nodes[node].ifaces.len()).collect() } else { vec![iface(net, name)?] };
                for i in l {
                    net.nodes[node].ifaces[i].ospf = Some(OspfIface { area, cost });
                }
            }
        }
        "bgp" => {
            if w.get(1).is_some_and(|x| x == "redistribute") {
                let r = redistribute(&arg(2, "what to redistribute")?)?;
                net.nodes[node].bgp.as_mut().ok_or("write `bgp AS` first")?.redistribute = r;
                return Ok(());
            }
            let asn = arg(1, "an AS number")?.parse().map_err(|_| "bgp needs an AS number")?;
            let nets = if w.len() > 2 { nets_list(w.get(2))? } else { vec![] };
            let b = net.nodes[node].bgp.get_or_insert_default();
            b.asn = asn;
            b.nets.extend(nets);
        }
        "peer" => {
            let ip = arg(1, "an address")?.parse().map_err(|_| "peer needs an address")?;
            let asn = arg(2, "an AS number")?.parse().map_err(|_| "write `peer ADDRESS AS`")?;
            let mut p = Peer {
                ip,
                asn,
                local_pref: None,
                med: None,
                prepend: 0,
                allow_in: None,
                allow_out: None,
                rr_client: false,
                next_hop_self: false,
                file: cx.file.into(),
                line: cx.line,
            };
            let mut it = w[3..].iter();
            while let Some(o) = it.next() {
                let num = |v: Option<&String>| v.and_then(|v| v.parse().ok()).ok_or_else(|| format!("{o} needs a number"));
                match o.as_str() {
                    "pref" => p.local_pref = Some(num(it.next())?),
                    "med" => p.med = Some(num(it.next())?),
                    "prepend" => p.prepend = num(it.next())?.min(50) as u8,
                    "in" => p.allow_in = Some(nets_list(it.next())?),
                    "out" => p.allow_out = Some(nets_list(it.next())?),
                    "client" => p.rr_client = true,
                    "self" => p.next_hop_self = true,
                    x => return Err(format!("`{x}` is not known for a peer").into()),
                }
            }
            net.nodes[node].bgp.as_mut().ok_or("write `bgp AS` before its peers")?.peers.push(p);
        }
        "iptables" | "nft" => {
            let f = arg(1, "a file")?;
            let text = load(&f)?;
            let r = if w[0] == "nft" { nft::parse(net, node, &f, &text) } else { iptables::parse(net, node, &f, &text) };
            r.map_err(Fail::Inside)?;
        }
        x => {
            let known =
                ["route", "vrf", "input", "forward", "output", "acl", "dnat", "snat", "ospf", "bgp", "peer", "iptables", "nft"];
            return Err(format!("`{x}` is not a stage{}", near(x, known.into_iter())).into());
        }
    }
    Ok(())
}

fn endpoint(net: &Network, t: &str) -> Res<Endpoint> {
    if t == "any" {
        return Ok(Endpoint::Any);
    }
    if let Some(n) = net.node(t) {
        return Ok(Endpoint::Node(n));
    }
    let mut l = vec![];
    for a in t.split(',') {
        l.extend(nets_of(net, a)?);
    }
    Ok(Endpoint::Nets(l))
}

fn assertion(net: &mut Network, cx: &Cx, w: &[String]) -> Res<()> {
    let usage = "write `assert SRC -> DST [SERVICE] reachable|blocked`";
    if w.len() < 5 || w[2] != "->" {
        return Err(usage.into());
    }
    let mut a = Assertion {
        text: w[1..].join(" "),
        file: cx.file.into(),
        line: cx.line,
        src: endpoint(net, &w[1])?,
        dst: endpoint(net, &w[3])?,
        services: vec![],
        expect: Expect::Reachable,
        via: None,
        oneway: false,
    };
    let mut said = false;
    let mut it = w[4..].iter();
    while let Some(t) = it.next() {
        match t.as_str() {
            "reachable" | "blocked" => {
                a.expect = if t == "blocked" { Expect::Blocked } else { Expect::Reachable };
                said = true;
            }
            "via" => {
                let n = it.next().ok_or("via needs a device")?;
                a.via = Some(net.node(n).ok_or_else(|| format!("there is no device {n}"))?);
            }
            "oneway" => a.oneway = true,
            t => a.services.extend(service(cx, t).ok_or_else(|| format!("`{t}` is not a service; {usage}"))?),
        }
    }
    if !said {
        return Err(usage.into());
    }
    if a.via.is_some() && a.expect == Expect::Blocked {
        return Err("`via` only makes sense with reachable".into());
    }
    net.asserts.push(a);
    Ok(())
}
