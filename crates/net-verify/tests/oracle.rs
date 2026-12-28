//! Compares the symbolic engine with a second simulator that moves one packet at a time.
//!
//! The second one shares only the network model with the engine: no packet sets, no tries, no caching. It is slow and
//! plain on purpose, so that a mistake is unlikely to be made in both.

use net_core::*;
use net_verify::sim::{Engine, Fate, Start};
use net_verify::space::Packet;
use std::fmt::Write;
use std::net::{IpAddr, Ipv4Addr};

// ---- One packet at a time ----

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Got {
    Node(usize),
    Subnet(usize, usize),
    Dropped(&'static str, usize),
}

fn name_hit(l: &[String], n: Option<&str>) -> bool {
    n.is_some_and(|n| l.iter().any(|p| p.strip_suffix(['+', '*']).map_or(p == n, |x| n.starts_with(x))))
}

fn hit(net: &Network, node: usize, c: &Cond, p: &Packet, i: Option<&str>, o: Option<&str>) -> bool {
    let within = |l: &[IpNet], a: IpAddr| l.iter().any(|n| n.contains(&a));
    let port = |l: &[(u16, u16)], p: u16| l.iter().any(|r| (r.0..=r.1).contains(&p));
    match c {
        Cond::Src(l, n) => within(l, p.src) != *n,
        Cond::Dst(l, n) => within(l, p.dst) != *n,
        Cond::Proto(l, n) => l.contains(&p.proto) != *n,
        Cond::Sport(l, n) => port(l, p.sport) != *n,
        Cond::Dport(l, n) => port(l, p.dport) != *n,
        Cond::Iif(l, n) => name_hit(l, i) != *n,
        Cond::Oif(l, n) => name_hit(l, o) != *n,
        Cond::State { new, .. } => *new,
        Cond::SrcLocal(n) => net.nodes[node].owns(p.src) != *n,
        Cond::DstLocal(n) => net.nodes[node].owns(p.dst) != *n,
        Cond::Translated { .. } => panic!("not generated"),
        Cond::Unknown(_) => panic!("not generated"),
    }
}

/// The action that decides, if any.
fn run(net: &Network, node: usize, c: usize, p: &Packet, i: Option<&str>, o: Option<&str>) -> Option<Action> {
    let chain = &net.chains[c];
    for r in &chain.rules {
        if !r.conds.iter().all(|c| hit(net, node, c, p, i, o)) {
            continue;
        }
        match &r.action {
            Action::Continue => {}
            Action::Return => break,
            Action::Jump(t) => {
                if let Some(a) = run(net, node, net.chain(&chain.scope, t).unwrap(), p, i, o) {
                    return Some(a);
                }
            }
            // A return from there does not come back here, but the default of a built-in chain still counts.
            Action::Goto(t) => return run(net, node, net.chain(&chain.scope, t).unwrap(), p, i, o).or(chain.policy.clone()),
            a => return Some(a.clone()),
        }
    }
    chain.policy.clone()
}

fn passes(net: &Network, node: usize, l: &[usize], p: &Packet, i: Option<&str>, o: Option<&str>) -> bool {
    l.iter().all(|c| !run(net, node, *c, p, i, o).is_some_and(|a| a.is_deny()))
}

fn first(l: &[IpNet]) -> IpAddr {
    l[0].addr()
}

/// All interfaces that share a subnet.
fn wire(net: &Network, n: usize, f: usize) -> Vec<(usize, usize)> {
    let a = net.nodes[n].ifaces[f].addrs[0].trunc();
    let mut out = vec![];
    for (m, node) in net.nodes.iter().enumerate() {
        for (g, i) in node.ifaces.iter().enumerate() {
            if (m, g) != (n, f) && i.addrs[0].trunc() == a {
                out.push((m, g));
            }
        }
    }
    out
}

fn step(
    net: &Network,
    node: usize,
    iif: Option<usize>,
    mut p: Packet,
    seen: &mut Vec<(usize, Option<usize>, Packet)>,
    out: &mut Vec<Got>,
) {
    let n = &net.nodes[node];
    if seen.contains(&(node, iif, p)) {
        return out.push(Got::Dropped("loop", node));
    }
    seen.push((node, iif, p));
    let i = iif.map(|i| n.ifaces[i].name.as_str());
    if let Some(f) = iif {
        if !passes(net, node, &n.ifaces[f].acl_in, &p, i, None) {
            return out.push(Got::Dropped("denied", node));
        }
        for c in &n.hooks.prerouting {
            if let Some(Action::Dnat(to, port)) = run(net, node, *c, &p, i, None) {
                p.dst = first(&to);
                p.dport = port.map_or(p.dport, |x| x.0);
            }
        }
        if n.owns(p.dst) {
            return out.push(if passes(net, node, &n.hooks.input, &p, i, None) {
                Got::Node(node)
            } else {
                Got::Dropped("denied", node)
            });
        }
        if n.kind == Kind::Host {
            return out.push(Got::Dropped("host", node));
        }
    }
    // Longest prefix, then lowest distance; connected subnets come before static routes.
    let mut best: Option<(u8, u8)> = None;
    let mut ways: Vec<(Option<usize>, Option<IpAddr>)> = vec![];
    let mut offer = |len: u8, dist: u8, way: (Option<usize>, Option<IpAddr>)| {
        let rank = (len, 255 - dist);
        if best.is_none_or(|b| rank > b) {
            best = Some(rank);
            ways.clear();
        }
        if best == Some(rank) && !ways.contains(&way) {
            ways.push(way);
        }
    };
    for (f, i) in n.ifaces.iter().enumerate() {
        if i.addrs[0].contains(&p.dst) {
            offer(i.addrs[0].prefix_len(), 0, (Some(f), None));
        }
    }
    for r in n.routes.iter().filter(|r| r.dst.contains(&p.dst)) {
        match &r.via {
            Via::Null => offer(r.dst.prefix_len(), r.distance, (None, None)),
            Via::Ip(ip) => {
                if let Some(f) = n.ifaces.iter().position(|i| i.addrs[0].contains(ip)).filter(|_| !n.owns(*ip)) {
                    offer(r.dst.prefix_len(), r.distance, (Some(f), Some(*ip)));
                }
            }
            Via::Iface(_) => panic!("not generated"),
        }
    }
    if ways.is_empty() {
        return out.push(Got::Dropped("no route", node));
    }
    for (f, gw) in ways {
        let Some(f) = f else {
            out.push(Got::Dropped("null", node));
            continue;
        };
        let mut p = p;
        let o = Some(n.ifaces[f].name.as_str());
        let filter = if iif.is_some() { &n.hooks.forward } else { &n.hooks.output };
        if !passes(net, node, filter, &p, i, o) {
            out.push(Got::Dropped("denied", node));
            continue;
        }
        let mut sports = vec![p.sport];
        for c in &n.hooks.postrouting {
            match run(net, node, *c, &p, None, o) {
                Some(Action::Snat(to, _)) => p.src = first(&to),
                Some(Action::Masquerade) => p.src = n.ifaces[f].addrs[0].addr(),
                _ => continue,
            }
            // The device may pick another source port. One inside and one outside the only range that rules ask for.
            sports = vec![1500, 40000];
        }
        for sport in sports {
            p.sport = sport;
            if !passes(net, node, &n.ifaces[f].acl_out, &p, i, o) {
                out.push(Got::Dropped("denied", node));
                continue;
            }
            let to = gw.unwrap_or(p.dst);
            match wire(net, node, f).into_iter().find(|(m, g)| net.nodes[*m].ifaces[*g].addrs[0].addr() == to) {
                Some((m, g)) => step(net, m, Some(g), p, &mut seen.clone(), out),
                None if gw.is_some() => out.push(Got::Dropped("no neighbour", node)),
                None => out.push(Got::Subnet(node, f)),
            }
        }
    }
}

fn kind_of(f: &Fate) -> Got {
    match f {
        Fate::Accepted(n) => Got::Node(*n),
        Fate::Subnet(n, i) => Got::Subnet(*n, *i),
        Fate::Denied(n, _) => Got::Dropped("denied", *n),
        Fate::NoRoute(n) => Got::Dropped("no route", *n),
        Fate::NullRoute(n) => Got::Dropped("null", *n),
        Fate::NoNeighbor(n, _) => Got::Dropped("no neighbour", *n),
        Fate::NotARouter(n) => Got::Dropped("host", *n),
        Fate::Loop(n) => Got::Dropped("loop", *n),
        Fate::Unsent => unreachable!("hosts have one address"),
    }
}

// ---- Random networks ----

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as usize % n
    }
    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }
    fn pick<'a, T>(&mut self, l: &'a [T]) -> &'a T {
        &l[self.below(l.len())]
    }
}

/// Routers in a line, sometimes closed to a ring, each with a subnet and a host, and with random rules.
fn network(r: &mut Rng) -> String {
    let n = 2 + r.below(3);
    let ring = n > 2 && r.one_in(2);
    let mut t = String::new();
    for i in 0..n {
        let mut l = format!("router r{i} lan=10.0.{i}.1/24");
        if i + 1 < n || ring {
            write!(l, " right=172.16.{i}.1/30").unwrap();
        }
        if i > 0 || ring {
            write!(l, " left=172.16.{}.2/30", (i + n - 1) % n).unwrap();
        }
        writeln!(t, "{l}\nhost h{i} 10.0.{i}.{}/24 gw 10.0.{i}.1", 2 + r.below(6)).unwrap();
    }
    let addrs = [
        "10.0.0.0/8",
        "10.0.0.0/23",
        "10.0.1.0/24",
        "10.0.0.0/24",
        "10.0.2.4/30",
        "10.0.1.5",
        "h0",
        "h1",
        "!h1",
        "!10.0.0.0/23",
        "any",
        "any",
        "r0,r1",
    ];
    let ports = ["", "tcp", "udp", "tcp/22", "tcp/80,443", "tcp/20-90", "udp/53", "any/50-60", "icmp"];
    for i in 0..n {
        let right = (i + 1 < n || ring).then(|| format!("172.16.{i}.2"));
        let left = (i > 0 || ring).then(|| format!("172.16.{}.1", (i + n - 1) % n));
        let hops: Vec<&String> = left.iter().chain(&right).collect();
        for j in (0..n).filter(|j| *j != i) {
            // Mostly the right way round, sometimes the wrong way, to make loops.
            let good = if j > i { right.as_ref().or(left.as_ref()) } else { left.as_ref().or(right.as_ref()) };
            let via = if r.one_in(5) { r.pick(&hops).to_string() } else { good.unwrap().clone() };
            if !r.one_in(8) {
                writeln!(t, "r{i} | route 10.0.{j}.0/24 via {via}").unwrap();
            }
            if r.one_in(6) {
                writeln!(t, "r{i} | route 10.0.{j}.4/30 via {}", if r.one_in(3) { "null" } else { r.pick(&hops) }).unwrap();
            }
        }
        if r.one_in(3) {
            writeln!(t, "r{i} | route default via {}", r.pick(&hops)).unwrap();
        }
        let rules = |t: &mut String, r: &mut Rng, head: &str, count: usize, ifs: bool| {
            writeln!(t, "{head} default {}", r.pick(&["allow", "deny"])).unwrap();
            for _ in 0..count {
                let side = if ifs && r.one_in(3) { r.pick(&[" in lan", " out lan"]) } else { "" };
                let act = r.pick(&["allow", "deny"]);
                writeln!(t, "{head} {act} {} {} -> {}{side}", r.pick(&ports), r.pick(&addrs), r.pick(&addrs)).unwrap();
            }
        };
        if r.one_in(2) {
            let c = 1 + r.below(6);
            rules(&mut t, r, &format!("r{i} | forward"), c, true);
        }
        if r.one_in(3) {
            rules(&mut t, r, &format!("r{i} | acl lan {}", if i % 2 == 0 { "in" } else { "out" }), 3, false);
        }
        if r.one_in(4) {
            rules(&mut t, r, &format!("h{i} | input"), 3, false);
        }
        if r.one_in(4) {
            rules(&mut t, r, &format!("r{i} | input"), 2, false);
        }
        if r.one_in(3) {
            writeln!(
                t,
                "r{i} | dnat {} {} -> {} to h{}{}",
                r.pick(&ports),
                r.pick(&addrs),
                r.pick(&addrs),
                r.below(n),
                r.pick(&["", ":80", ":22"])
            )
            .unwrap();
        }
        if r.one_in(3) {
            writeln!(
                t,
                "r{i} | snat {} -> {} to {}",
                r.pick(&addrs),
                r.pick(&addrs),
                r.pick(&["masquerade", "10.0.1.5", "10.0.0.7"])
            )
            .unwrap();
        }
    }
    if r.one_in(3) {
        t += "r0 | iptables rules.v4\n";
    }
    t
}

fn iptables(r: &mut Rng) -> String {
    let mut t =
        String::from("*filter\n:INPUT ACCEPT [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n:one - [0:0]\n:two - [0:0]\n");
    for (chain, targets) in [
        ("FORWARD", vec!["ACCEPT", "DROP", "one", "two", "one"]),
        ("one", vec!["ACCEPT", "RETURN", "two", "REJECT", "LOG"]),
        ("two", vec!["ACCEPT", "RETURN", "DROP"]),
    ] {
        for _ in 0..2 + r.below(4) {
            let m = r.pick(&[
                "",
                "-s 10.0.0.0/24",
                "! -d 10.0.1.0/24",
                "-p tcp -m multiport --dports 22,80:90",
                "-p tcp ! --dport 80",
                "-i lan",
                "! -o lan",
                "-p udp --sport 1000:2000",
                "-m iprange --src-range 10.0.0.3-10.0.1.6",
            ]);
            let j = if r.one_in(5) { "-g" } else { "-j" };
            let mut to = *r.pick(&targets);
            if j == "-g" && !matches!(to, "one" | "two") {
                to = if chain == "FORWARD" { "one" } else { "two" };
            }
            if chain == "two" && matches!(to, "one" | "two") {
                to = "RETURN";
            }
            let j = if matches!(to, "one" | "two") { j } else { "-j" };
            writeln!(t, "-A {chain} {m} {j} {to}").unwrap();
        }
    }
    t + "COMMIT\n"
}

fn packet(r: &mut Rng, from: IpAddr) -> Packet {
    let dst = Ipv4Addr::new(10, 0, r.below(4) as u8, r.below(9) as u8);
    let dst = if r.one_in(8) { Ipv4Addr::new(172, 16, r.below(3) as u8, 1 + r.below(2) as u8) } else { dst };
    let proto = *r.pick(&[TCP, TCP, UDP, ICMP]);
    let dport = *r.pick(&[22, 53, 80, 443, 85, 8080, 55]);
    let sport = *r.pick(&[1000, 1500, 40000]);
    Packet { src: from, dst: dst.into(), proto, sport, dport }
}

#[test]
fn agrees_with_a_simple_simulator() {
    let mut r = Rng(0x2545_F491_4F6C_DD1D);
    let (mut compared, mut delivered, mut looped) = (0, 0, 0);
    let rounds = std::env::var("ORACLE_ROUNDS").ok().and_then(|s| s.parse().ok()).unwrap_or(400);
    for round in 0..rounds {
        let text = network(&mut r);
        let ipt = iptables(&mut r);
        let net = net_parse::parse(&[("random.net".into(), text.clone())], &|_| Ok(ipt.clone()))
            .unwrap_or_else(|e| panic!("{text}\n{e:?}"));
        let mut e = Engine::new(&net);
        for h in (0..net.nodes.len()).filter(|n| net.nodes[*n].kind == Kind::Host) {
            // Every packet at once ...
            let home = e.home(Start::Node(h));
            let ends = e.send(Start::Node(h), home);
            for _ in 0..40 {
                // ... and then single ones, which must be in exactly the ends that the simple simulator finds.
                let p = packet(&mut r, net.nodes[h].ifaces[0].addrs[0].addr());
                let one = e.sp.packet(&p);
                let mut a: Vec<Got> = ends.iter().filter(|x| e.sp.meets(x.flow.orig, one)).map(|x| kind_of(&x.fate)).collect();
                let mut b = vec![];
                step(&net, h, None, p, &mut vec![], &mut b);
                a.sort();
                a.dedup();
                b.sort();
                b.dedup();
                // The routers of a circle all lie on it; which one notices is not the point.
                let same = |l: &mut Vec<Got>| {
                    for g in l.iter_mut() {
                        if let Got::Dropped("loop", n) = g {
                            *n = 0;
                        }
                    }
                    l.dedup();
                };
                same(&mut a);
                same(&mut b);
                assert_eq!(a, b, "round {round}, packet {p}\n{text}\n{ipt}");
                compared += 1;
                delivered += b.iter().any(|g| !matches!(g, Got::Dropped(..))) as usize;
                looped += b.iter().any(|g| matches!(g, Got::Dropped("loop", _))) as usize;
            }
        }
    }
    println!("{compared} packets compared, {delivered} delivered, {looped} in loops");
    // Make sure that the random networks are worth something.
    if rounds >= 100 {
        assert!(delivered > compared / 10 && looped > 0, "{delivered} of {compared} delivered, {looped} looped");
    }
}
