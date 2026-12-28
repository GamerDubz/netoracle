use crate::route;
use crate::sim::*;
use crate::space::*;
use net_core::*;
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Default)]
pub struct Options {
    /// Skip the findings and only judge the assertions.
    pub asserts_only: bool,
}

/// How one assertion went.
#[derive(Clone, Debug, Serialize)]
pub struct Check {
    pub assert: String,
    pub pass: bool,
    /// The condition on which it depends, when the model cannot tell whether that is met. Such an assertion does not pass.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unknown: Option<String>,
    pub expect: Expect,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub file: String,
    pub line: u32,
    /// Why, in one sentence.
    pub reason: String,
    /// The way of the packet that shows it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub path: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub packet: Option<String>,
    /// The rule that decided.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<RuleRef>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub fix: String,
    /// Whether the packets of `path` arrive.
    #[serde(skip)]
    pub delivered: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Report {
    /// False when an assertion fails or a finding is an error.
    pub ok: bool,
    pub passed: usize,
    pub failed: usize,
    /// How many of those that failed may hold after all.
    #[serde(skip_serializing_if = "is_zero")]
    pub unknown: usize,
    pub asserts: Vec<Check>,
    pub findings: Vec<Finding>,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

const DATA: &[(u16, &str)] = &[
    (445, "SMB"),
    (1433, "SQL Server"),
    (1521, "Oracle"),
    (2375, "Docker"),
    (2379, "etcd"),
    (3306, "MySQL"),
    (5432, "PostgreSQL"),
    (5984, "CouchDB"),
    (6379, "Redis"),
    (9200, "Elasticsearch"),
    (10250, "kubelet"),
    (11211, "memcached"),
    (27017, "MongoDB"),
];
const ADMIN: &[(u16, &str)] = &[(22, "SSH"), (23, "Telnet"), (3389, "RDP"), (5900, "VNC"), (5985, "WinRM")];

pub fn check(net: &Network, opt: Options) -> Report {
    let mut e = Engine::new(net);
    let mut asserts = vec![];
    let mut wanted: Vec<(usize, Set)> = vec![];
    for a in &net.asserts {
        let c = assertion(&mut e, a);
        if a.expect == Expect::Reachable
            && let Endpoint::Node(d) = a.dst
        {
            let s = service(&mut e, &a.services);
            wanted.push((d, s));
        }
        asserts.push(c);
    }
    let mut findings = net.notes.clone();
    if !opt.asserts_only {
        findings.extend(e.routes.findings.iter().cloned());
        findings.extend(addresses(net, &e.segs));
        findings.extend(route::trace_all(net, &e.segs, &e.of, &e.routes));
        let world = World::new(&mut e);
        findings.extend(rules(&mut e, &world));
        findings.extend(exposure(&mut e, &world, &wanted));
    }
    findings.sort_by(|a, b| (a.level, &a.file, a.line, a.code).cmp(&(b.level, &b.file, b.line, b.code)));
    let failed = asserts.iter().filter(|c| !c.pass).count();
    Report {
        ok: failed == 0 && findings.iter().all(|f| f.level != Level::Error),
        passed: asserts.len() - failed,
        failed,
        unknown: asserts.iter().filter(|c| c.unknown.is_some()).count(),
        asserts,
        findings,
    }
}

pub(crate) fn service(e: &mut Engine, l: &[Service]) -> Set {
    if l.is_empty() {
        return e.sp.all();
    }
    let mut s = e.sp.none();
    for x in l {
        let mut t = e.sp.all();
        match (x.proto, x.ports) {
            (Some(p), _) => t = e.sp.value(PROTO, p as u128),
            // A port without a protocol means both that have ports.
            (None, Some(_)) => {
                let (a, b) = (e.sp.value(PROTO, TCP as u128), e.sp.value(PROTO, UDP as u128));
                t = e.sp.or(a, b);
            }
            _ => {}
        }
        if let Some(p) = x.ports {
            let p = e.sp.ports(DPORT, &[p]);
            t = e.sp.and(t, p);
        }
        s = e.sp.or(s, t);
    }
    s
}

/// The places packets of an endpoint come from, with their source addresses.
fn sources(e: &mut Engine, p: &Endpoint) -> Vec<(Start, Set)> {
    match p {
        Endpoint::Node(n) => {
            let h = e.home(Start::Node(*n));
            vec![(Start::Node(*n), h)]
        }
        Endpoint::Any => e.starts().into_iter().map(|s| (s, e.home(s))).collect(),
        Endpoint::Nets(l) => {
            let mut rem = e.sp.nets(SRC, l);
            let mut out = vec![];
            let mut starts: Vec<Start> =
                (0..e.net.nodes.len()).filter(|n| e.net.nodes[*n].kind != Kind::Cloud).map(Start::Node).collect();
            // Any wire will do here: the addresses were asked for by name.
            starts.extend(
                (0..e.segs.len())
                    .filter(|s| e.segs[*s].members.iter().any(|m| e.net.nodes[m.0].kind != Kind::Cloud))
                    .map(Start::Segment),
            );
            starts.extend((0..e.net.nodes.len()).filter(|n| e.net.nodes[*n].kind == Kind::Cloud).map(Start::Node));
            for s in starts {
                let h = e.home(s);
                let x = e.sp.and(rem, h);
                if !e.sp.is_none(x) {
                    rem = e.sp.minus(rem, x);
                    out.push((s, x));
                }
            }
            out
        }
    }
}

struct Verdict {
    pass: bool,
    unknown: Option<String>,
    reason: String,
    fix: String,
    /// The packet to show, and where it starts.
    show: Option<(Start, Packet)>,
    rule: Option<RuleRef>,
    /// A path to use instead of following the packet.
    path: Option<(Vec<String>, bool)>,
}

fn assertion(e: &mut Engine, a: &Assertion) -> Check {
    let v = judge(e, a);
    let (mut path, mut packet, mut delivered) = (vec![], None, false);
    if let Some((from, p)) = v.show {
        packet = Some(p.to_string());
        let ends = e.explain(from, &p);
        // Prefer the way that ends as the verdict says.
        let want = a.expect == Expect::Reachable && v.pass || a.expect == Expect::Blocked && !v.pass;
        if let Some(x) = ends.iter().find(|x| x.fate.delivered() == want).or(ends.first()) {
            path = e.path_names(&x.flow);
            delivered = x.fate.delivered();
            if let Start::Segment(_) = from {
                path.insert(0, e.start_name(from));
            }
            if let Fate::Subnet(n, i) = x.fate {
                path.push(e.start_name(Start::Segment(e.of[n][i])));
            }
        }
    }
    if let Some((p, d)) = v.path {
        (path, delivered) = (p, d);
    }
    Check {
        assert: a.text.clone(),
        pass: v.pass,
        unknown: v.unknown,
        expect: a.expect,
        file: a.file.clone(),
        line: a.line,
        reason: v.reason,
        path,
        packet,
        rule: v.rule,
        fix: v.fix,
        delivered,
    }
}

fn union(e: &mut Engine, l: impl IntoIterator<Item = Set>) -> Set {
    let mut s = e.sp.none();
    for x in l {
        s = e.sp.or(s, x);
    }
    s
}

fn rule_ref(e: &Engine, f: &Fate) -> Option<RuleRef> {
    let Fate::Denied(_, id) = f else { return None };
    let (rule, line) = e.rule_text(*id);
    Some(RuleRef { rule, line })
}

/// Whether the model has conditions that it cannot judge at all.
fn guesses(net: &Network) -> bool {
    net.chains.iter().flat_map(|c| &c.rules).flat_map(|r| &r.conds).any(|c| matches!(c, Cond::Unknown(_)))
}

/// What the way of one packet depends on, if that cannot be known: the condition of a rule that it met, when it gets
/// there or not depending on it.
fn depends(e: &mut Engine, s: Start, p: &Packet) -> Option<String> {
    if !guesses(e.net) {
        return None;
    }
    let ends = e.explain(s, p);
    if ends.iter().all(|x| x.fate.delivered()) || !ends.iter().any(|x| x.fate.delivered()) {
        return None;
    }
    let ids = ends.iter().flat_map(|x| {
        let last = if let Fate::Denied(_, id) = x.fate { Some(id) } else { None };
        last.into_iter().chain(x.flow.hops.iter().flat_map(|h| h.rules.iter().copied()))
    });
    let mut l: Vec<String> = vec![];
    for id in ids {
        let Some(r) = id.rule.map(|r| &e.net.chains[id.chain].rules[r]).filter(|r| r.action != Action::Continue) else {
            continue;
        };
        for c in &r.conds {
            if let Cond::Unknown(t) = c
                && !l.contains(t)
            {
                l.push(t.clone());
            }
        }
    }
    (!l.is_empty()).then(|| l.join(", "))
}

fn judge(e: &mut Engine, a: &Assertion) -> Verdict {
    let svc = service(e, &a.services);
    let from = sources(e, &a.src);
    let fail = |reason: String, fix: &str| Verdict {
        pass: false,
        unknown: None,
        reason,
        fix: fix.into(),
        show: None,
        rule: None,
        path: None,
    };
    if from.is_empty() {
        return fail(
            "the source address is not in any subnet of this network, and there is no cloud node it could come from".into(),
            "add the subnet or a cloud node, or correct the address",
        );
    }
    // The packets that name the destination directly.
    let dst = match &a.dst {
        Endpoint::Node(n) if e.net.nodes[*n].kind == Kind::Cloud => e.outside(*n, DST),
        Endpoint::Node(n) => {
            let l: Vec<IpNet> = e.net.nodes[*n].addrs().map(|a| IpNet::from(a.addr())).collect();
            e.sp.nets(DST, &l)
        }
        Endpoint::Nets(l) => e.sp.nets(DST, l),
        Endpoint::Any if a.expect == Expect::Blocked => e.sp.all(),
        Endpoint::Any => {
            let clouds: Vec<usize> = (0..e.net.nodes.len()).filter(|n| e.net.nodes[*n].kind == Kind::Cloud).collect();
            if clouds.is_empty() {
                return fail(
                    "`any` as a destination that must be reachable means the outside, and there is no cloud node".into(),
                    "add a cloud node",
                );
            }
            let l: Vec<Set> = clouds.into_iter().map(|c| e.outside(c, DST)).collect();
            union(e, l)
        }
    };
    match a.expect {
        Expect::Blocked => blocked(e, a, &from, dst, svc),
        Expect::Reachable => reachable(e, a, &from, dst, svc),
    }
}

fn blocked(e: &mut Engine, a: &Assertion, from: &[(Start, Set)], dst: Set, svc: Set) -> Verdict {
    let mut reason = None;
    let mut maybe = None;
    let guesses = guesses(e.net);
    for &(s, src) in from {
        // Any destination address counts: a translation may lead to the target from somewhere else.
        let ends = e.send(s, src);
        // Packets that may also be stopped. The ones that surely arrive are the better proof.
        let lost = if guesses {
            union(e, ends.iter().filter(|x| !x.fate.delivered()).map(|x| x.flow.orig).collect::<Vec<_>>())
        } else {
            e.sp.none()
        };
        for x in ends {
            if !x.fate.delivered() {
                // Remember what stopped the direct packets, to say why the assertion holds.
                let t = e.sp.and(x.flow.orig, dst);
                let t = e.sp.and(t, svc);
                if reason.is_none() && x.fate != Fate::Unsent && e.sp.pick(t).is_some() {
                    reason = Some((s, t, x.fate.clone()));
                }
                continue;
            }
            let hit = match (&a.dst, &x.fate) {
                (Endpoint::Node(n), Fate::Accepted(m)) if n == m => x.flow.cur,
                (Endpoint::Node(_), _) => continue,
                (Endpoint::Any, Fate::Accepted(m)) if s == Start::Node(*m) => continue,
                _ => {
                    // By the address it was sent to, or the one it ended up with.
                    let a1 = e.sp.and(x.flow.cur, dst);
                    let a2 = e.sp.and(x.flow.orig, dst);
                    let back = narrow_back(e, &x, a1);
                    let both = e.sp.or(back, a2);
                    if e.sp.is_none(both) {
                        continue;
                    }
                    narrow_fwd(e, &x, both)
                }
            };
            // The port may be named as the target sees it or as the sender does.
            let near = e.sp.and(hit, svc);
            let o1 = narrow_back(e, &x, near);
            let o2 = narrow_back(e, &x, hit);
            let o2 = e.sp.and(o2, svc);
            let bad = e.sp.or(o1, o2);
            let sure = e.sp.minus(bad, lost);
            let bad = if e.sp.is_none(sure) { bad } else { sure };
            if let Some(p) = e.sp.pick(bad) {
                let unknown = depends(e, s, &p);
                if unknown.is_some() && maybe.is_some() {
                    continue;
                }
                let (blocks, _) = e.sp.blocks(bad, 1);
                let what = blocks.first().map(|b| b.service()).unwrap_or_default();
                let to = blocks.first().map(|b| b.dst_text()).unwrap_or_default();
                let ends = e.explain(s, &p);
                let rule = ends.iter().find(|x| x.fate.delivered()).and_then(|x| e.let_through(x));
                let rule = rule.map(|r| e.rule_text(r)).map(|(rule, line)| RuleRef { rule, line });
                let by = match &rule {
                    Some(r) if r.line > 0 => format!(", let through by {} (line {})", r.rule, r.line),
                    Some(r) => format!(", let through by {}", r.rule),
                    None => ", and no filter is on the way".into(),
                };
                let (can, on) = match &unknown {
                    Some(u) => ("may be able to", format!(", depending on `{u}`")),
                    None => ("can", String::new()),
                };
                let v = Verdict {
                    pass: false,
                    reason: format!("{} {can} send {what} to {to}: {}{by}{on}", e.start_name(s), e.fate_text(&x.fate)),
                    unknown,
                    fix: if rule.is_some() {
                        "narrow or remove that rule, or put a deny before it".into()
                    } else {
                        "add a filter on the way".into()
                    },
                    show: Some((s, p)),
                    rule,
                    path: None,
                };
                if v.unknown.is_none() {
                    return v;
                }
                maybe = Some(v);
            }
        }
    }
    if let Some(v) = maybe {
        return v;
    }
    let (show, rule, why) = match reason {
        Some((s, t, f)) => (e.sp.pick(t).map(|p| (s, p)), rule_ref(e, &f), e.fate_text(&f)),
        None => (None, None, "no packet gets there".into()),
    };
    Verdict { pass: true, unknown: None, reason: why, fix: String::new(), show, rule, path: None }
}

/// The original form of some of the packets of an end.
fn narrow_back(e: &mut Engine, x: &End, cur: Set) -> Set {
    if x.flow.orig == x.flow.cur {
        return cur;
    }
    if e.sp.is_none(cur) {
        return cur;
    }
    let w = e.sp.forget(cur, x.flow.rewritten());
    e.sp.and(x.flow.orig, w)
}

fn narrow_fwd(e: &mut Engine, x: &End, orig: Set) -> Set {
    if x.flow.orig == x.flow.cur {
        return orig;
    }
    let w = e.sp.forget(orig, x.flow.rewritten());
    e.sp.and(x.flow.cur, w)
}

fn reachable(e: &mut Engine, a: &Assertion, from: &[(Start, Set)], dst: Set, svc: Set) -> Verdict {
    // Clients choose their port from 32768 up (Linux), or 49152 up (everything else). Without this, a filter that stops
    // answers to port 80 would seem to break every service.
    let clients = {
        let high = e.sp.ports(SPORT, &[(32768, 65535)]);
        let with = service(e, &[Service { proto: Some(TCP), ports: None }, Service { proto: Some(UDP), ports: None }]);
        let without = e.sp.not(with);
        e.sp.or(high, without)
    };
    let mut shown = None;
    let mut maybe = None;
    let mut asked = false;
    for &(s, src) in from {
        if matches!((&a.dst, s), (Endpoint::Node(d), Start::Node(n)) if *d == n) {
            continue;
        }
        let want = e.sp.and(src, dst);
        let want = e.sp.and(want, svc);
        let mut want = e.sp.and(want, clients);
        let net = e.net;
        let good = |x: &End| match (&a.dst, &x.fate) {
            (Endpoint::Node(n), Fate::Accepted(m)) => n == m,
            // A cloud may be reached through another one.
            (Endpoint::Node(n), _) => net.nodes[*n].kind == Kind::Cloud && x.fate.delivered(),
            _ => x.fate.delivered(),
        };
        let mut ends = e.send(s, want);
        if matches!(a.dst, Endpoint::Node(_)) && !ends.iter().any(good) {
            // Perhaps the target is published under another address: find ones that work for every sender.
            let all = e.send(s, src);
            let mut got = e.sp.none();
            for x in all.iter().filter(|x| good(x)) {
                let near = e.sp.and(x.flow.cur, svc);
                let (o1, o2) = (narrow_back(e, x, near), e.sp.and(x.flow.orig, svc));
                let o = e.sp.or(o1, o2);
                got = e.sp.or(got, o);
            }
            if !e.sp.is_none(got) {
                let miss = e.sp.minus(src, got);
                let some_miss = e.sp.forget(miss, &[SRC, SPORT]);
                let named = e.sp.forget(got, &[SRC, SPORT]);
                let full = e.sp.minus(named, some_miss);
                let pick = if e.sp.is_none(full) { named } else { full };
                want = e.sp.and(src, pick);
                want = e.sp.and(want, clients);
                ends = e.send(s, want);
            }
        }
        if e.sp.is_none(want) {
            continue;
        }
        asked = true;
        let mut got = vec![];
        let mut unsent = vec![];
        for x in &ends {
            if x.fate == Fate::Unsent {
                unsent.push(x.flow.orig);
            } else if good(x) {
                got.push(x.flow.orig);
            }
        }
        let unsent = union(e, unsent);
        let want = e.sp.minus(want, unsent);
        let got = union(e, got);
        // Packets with no good end, or with a bad one besides (one of several equal paths, or a rule that only
        // sometimes matches).
        let never = e.sp.minus(want, got);
        for x in ends.iter().filter(|x| x.fate != Fate::Unsent && !good(x)) {
            let bad = e.sp.and(x.flow.orig, want);
            let hard = e.sp.and(bad, never);
            let sometimes = e.sp.is_none(hard);
            let show = if sometimes { bad } else { hard };
            let Some(p) = e.sp.pick(show) else { continue };
            // Say it about the packets that never arrive first.
            if sometimes && !e.sp.is_none(never) {
                continue;
            }
            let (b, _) = e.sp.blocks(show, 1);
            let part = if show == want { String::new() } else { format!("{} from {} ", b[0].service(), b[0].src_text()) };
            let unknown = if sometimes { depends(e, s, &p) } else { None };
            if unknown.is_some() && maybe.is_some() {
                continue;
            }
            let how = match (sometimes, &unknown) {
                (true, Some(_)) => "may be ",
                (true, None) => "on one of several ways, ",
                _ => "",
            };
            let on = unknown.as_ref().map_or(String::new(), |u| format!(", depending on `{u}`"));
            let fix = match &x.fate {
                Fate::Denied(_, id) if id.rule.is_none() => "add an allow rule for it to that chain",
                Fate::Denied(..) => "put an allow rule for it before that rule",
                Fate::NoRoute(_) => "add a route there",
                Fate::NoNeighbor(..) => "correct the next hop, or add the device that has that address",
                Fate::Loop(_) => "remove the route that sends packets back",
                Fate::Accepted(_) | Fate::Subnet(..) => "correct the address translation or the destination",
                _ => "",
            };
            let v = Verdict {
                pass: false,
                unknown,
                reason: format!("{part}{how}{}{on}", e.fate_text(&x.fate)),
                fix: fix.into(),
                show: Some((s, p)),
                rule: rule_ref(e, &x.fate),
                path: Some((e.path_names(&x.flow), x.fate.delivered())),
            };
            if v.unknown.is_none() {
                return v;
            }
            maybe = Some(v);
        }
        if !e.sp.is_none(never) {
            let show = e.sp.pick(never).map(|p| (s, p));
            return Verdict {
                pass: false,
                unknown: None,
                reason: "no packet gets there".into(),
                fix: String::new(),
                show,
                rule: None,
                path: None,
            };
        }
        for x in ends.iter().filter(|x| good(x)) {
            if let Some(v) = a.via
                && !x.flow.hops.iter().any(|h| h.node == v)
            {
                let show = e.sp.pick(x.flow.orig).map(|p| (s, p));
                return Verdict {
                    pass: false,
                    unknown: None,
                    reason: format!("it arrives without passing {}", e.net.nodes[v].name),
                    fix: format!("route it through {}", e.net.nodes[v].name),
                    show,
                    rule: None,
                    path: Some((e.path_names(&x.flow), true)),
                };
            }
            if a.oneway {
                continue;
            }
            if let Some((set, r)) = e.replies(s, x).into_iter().next() {
                let show = e.sp.pick(set).map(|p| (s, p));
                // Which condition the reply met is not written down, so any in that chain may be the one.
                let unknown = match r.fate {
                    Fate::Denied(_, id) => e.net.chains[id.chain].rules.iter().flat_map(|r| &r.conds).find_map(|c| match c {
                        Cond::Unknown(t) => Some(t.clone()),
                        _ => None,
                    }),
                    _ => None,
                };
                return Verdict {
                    pass: false,
                    unknown,
                    reason: format!("it arrives, but the reply is lost: {}", e.fate_text(&r.fate)),
                    fix: match r.fate {
                        Fate::NoRoute(n) if e.net.nodes[n].kind == Kind::Cloud => {
                            "the sender has a private address: translate it with a source NAT on the edge"
                        }
                        Fate::NoRoute(_) => "add a route back to the sender there",
                        Fate::Denied(..) => "allow established connections there, or make the filter stateful",
                        _ => "make replies take the way back through the same devices",
                    }
                    .into(),
                    show,
                    rule: rule_ref(e, &r.fate),
                    path: None,
                };
            }
        }
        if shown.is_none() {
            let g = e.sp.and(got, want);
            shown = e.sp.pick(g).map(|p| (s, p));
        }
    }
    if let Some(v) = maybe {
        return v;
    }
    if !asked {
        return Verdict {
            pass: false,
            unknown: None,
            reason: "there is no such packet: source and destination have no address family or place in common".into(),
            fix: "correct the source or the destination".into(),
            show: None,
            rule: None,
            path: None,
        };
    }
    let way = if a.oneway { "every packet arrives" } else { "every packet arrives and every reply comes back" };
    Verdict { pass: true, unknown: None, reason: way.into(), fix: String::new(), show: shown, rule: None, path: None }
}

/// The same address twice on one wire.
fn addresses(net: &Network, segs: &[Segment]) -> Vec<Finding> {
    let mut out = vec![];
    for s in segs {
        let mut seen: BTreeMap<std::net::IpAddr, usize> = BTreeMap::new();
        for (n, i) in &s.members {
            for a in &net.nodes[*n].ifaces[*i].addrs {
                if let Some(o) = seen.insert(a.addr(), *n) {
                    let mut f = Finding::new(
                        "duplicate-ip",
                        Level::Error,
                        format!("{} and {} both have the address {}", net.nodes[o].name, net.nodes[*n].name, a.addr()),
                    )
                    .node(&net.nodes[*n].name)
                    .fix("give one of them another address");
                    f.file = net.nodes[*n].file.clone();
                    f.line = net.nodes[*n].line;
                    out.push(f);
                }
            }
        }
    }
    out
}

/// Rules that never match, and rules that let the whole world in.
fn rules(e: &mut Engine, world: &World) -> Vec<Finding> {
    e.survey();
    let net = e.net;
    let mut out = vec![];
    let mut owner: BTreeMap<usize, usize> = BTreeMap::new();
    for (n, node) in net.nodes.iter().enumerate() {
        let l = node.hooks.all().chain(node.ifaces.iter().flat_map(|i| i.acl_in.iter().chain(&i.acl_out).copied()));
        for c in l {
            owner.entry(c).or_insert(n);
        }
    }
    // Chains reached by jumps belong to the device of the chain that jumps.
    loop {
        let mut more = vec![];
        for (&c, &n) in &owner {
            for r in &net.chains[c].rules {
                if let Action::Jump(t) | Action::Goto(t) = &r.action
                    && let Some(t) = net.chain(&net.chains[c].scope, t)
                    && !owner.contains_key(&t)
                {
                    more.push((t, n));
                }
            }
        }
        if more.is_empty() {
            break;
        }
        owner.extend(more);
    }
    for (c, chain) in net.chains.iter().enumerate() {
        let Some(&n) = owner.get(&c) else {
            if !chain.rules.is_empty() {
                out.push(
                    Finding::new("unused-chain", Level::Info, format!("nothing uses the chain {}", chain.title()))
                        .at(&chain.file, chain.line),
                );
            }
            continue;
        };
        let node = &net.nodes[n];
        let name = if node.synthetic { "" } else { &node.name };
        for (i, r) in chain.rules.iter().enumerate() {
            let hit = e.hits.get(&RuleId { chain: c, rule: Some(i) }).copied().unwrap_or(e.sp.none());
            let mut f = Finding::new("", Level::Warning, "").at(&chain.file, r.line).node(name);
            f.rule = r.id.clone();
            if e.sp.is_none(hit) {
                // `--ctstate INVALID` and `RELATED` are about packets outside this model.
                let odd = r.conds.iter().any(|c| matches!(c, Cond::State { new: false, established: false }));
                if chain.additive || odd {
                    continue;
                }
                let (own, _) = e.alone(c, i, n);
                if e.sp.is_none(own) {
                    f.code = "never-matches";
                    f.message = format!("`{}` matches no packet: its conditions rule each other out", r.text);
                    f.fix = "correct or remove the rule".into();
                    out.push(f);
                    continue;
                }
                // Which earlier rules take its packets away?
                let mut rem = own;
                let mut by: Vec<usize> = vec![];
                for (j, q) in chain.rules[..i].iter().enumerate() {
                    if matches!(q.action, Action::Continue | Action::Jump(_))
                        || q.conds.iter().any(|c| matches!(c, Cond::Unknown(_) | Cond::Translated { .. }))
                    {
                        continue;
                    }
                    let (s, _) = e.alone(c, j, n);
                    if e.sp.meets(rem, s) {
                        rem = e.sp.minus(rem, s);
                        by.push(j);
                    }
                    if e.sp.is_none(rem) {
                        break;
                    }
                }
                // A verdict map or a list makes several rules of one line; they may overlap.
                if r.line > 0 && by.iter().any(|j| chain.rules[*j].line == r.line) {
                    continue;
                }
                if by.is_empty() || !e.sp.is_none(rem) {
                    f.code = "unreachable-rule";
                    f.message = format!("`{}` never matches: no packet it asks for gets as far as this rule", r.text);
                    f.fix = "remove the rule, or move it to where those packets go".into();
                    f.because =
                        by.iter().map(|j| RuleRef { rule: chain.rules[*j].id.clone(), line: chain.rules[*j].line }).collect();
                    out.push(f);
                    continue;
                }
                // Name only the rules that it takes: one wide rule explains it better than three narrow ones before it.
                let mut k = 0;
                while by.len() > 1 && k < by.len() {
                    let mut rem = own;
                    for j in by.iter().enumerate().filter(|x| x.0 != k).map(|x| *x.1) {
                        let (s, _) = e.alone(c, j, n);
                        rem = e.sp.minus(rem, s);
                    }
                    if e.sp.is_none(rem) {
                        by.remove(k);
                    } else {
                        k += 1;
                    }
                }
                let same = by.iter().all(|j| chain.rules[*j].action == r.action);
                let verb = |one: &'static str, many: &'static str| if by.len() == 1 { one } else { many };
                let which: Vec<String> = by
                    .iter()
                    .take(5)
                    .map(|j| match chain.rules[*j].line {
                        0 => chain.rules[*j].id.clone(),
                        l => format!("line {l}"),
                    })
                    .collect();
                let which = which.join(", ") + if by.len() > 5 { " and others" } else { "" };
                f.because = by.iter().map(|j| RuleRef { rule: chain.rules[*j].id.clone(), line: chain.rules[*j].line }).collect();
                if same {
                    f.code = "redundant-rule";
                    f.message = format!(
                        "`{}` does nothing: {which} already {} every packet it asks for, with the same result",
                        r.text,
                        verb("matches", "match")
                    );
                    f.fix = "remove it".into();
                } else {
                    f.code = "shadowed-rule";
                    f.level = Level::Error;
                    f.message = format!(
                        "`{}` never takes effect: {which} {} those packets first and {} something else",
                        r.text,
                        verb("matches", "match"),
                        verb("does", "do")
                    );
                    f.fix = "move it before those rules, or remove it".into();
                }
                f.packet = e.sp.pick(own).map(|p| p.to_string());
                out.push(f);
                continue;
            }
            // Open to the world, judged from the rule alone. In a described network, `exposure` knows better.
            if r.action != Action::Accept || !node.ifaces.is_empty() || chain.name.eq_ignore_ascii_case("output") {
                continue;
            }
            let open = e.sp.and(hit, world.risky);
            // Most rules are for a few addresses: one look at all ports together is enough for them.
            if !world.wide(e, open) {
                continue;
            }
            let mut names = vec![];
            for (p, what, s) in &world.ports {
                let q = e.sp.and(open, *s);
                if world.wide(e, q) {
                    names.push((*p, *what));
                }
            }
            if !names.is_empty() {
                f.code = "open-to-world";
                f.message = format!("`{}` lets any address in the world connect to {}", r.text, list(&names));
                f.fix = "limit the source addresses".into();
                out.push(f);
            }
        }
    }
    out
}

/// Sets that every rule is compared with.
struct World {
    /// A new connection to one of `ports`, over an interface that no rule names: any interface must do.
    risky: Set,
    ports: Vec<(&'static u16, &'static &'static str, Set)>,
    /// The public /8 networks.
    nets: Vec<Set>,
}

impl World {
    fn new(e: &mut Engine) -> Self {
        let mut ports = vec![];
        for (p, what) in DATA.iter().chain(ADMIN) {
            ports.push((p, what, service(e, &[Service { proto: Some(TCP), ports: Some((*p, *p)) }])));
        }
        let mut risky = union(e, ports.iter().map(|p| p.2));
        for f in [EST, IIF, OIF] {
            let none = e.sp.value(f, 0);
            risky = e.sp.and(risky, none);
        }
        let v4 = (1..224u8).filter(|a| *a != 10 && *a != 127).map(|a| IpNet::new(std::net::Ipv4Addr::new(a, 0, 0, 0).into(), 8));
        let v6 = (0x20..0x40u16).map(|a| IpNet::new(std::net::Ipv6Addr::new(a << 8, 0, 0, 0, 0, 0, 0, 0).into(), 8));
        let nets = v4.chain(v6).flatten().map(|n| e.sp.net(SRC, n)).collect();
        Self { risky, ports, nets }
    }

    /// Whether anybody can send these packets, and not only some known addresses: a whole /8 of public addresses is enough.
    fn wide(&self, e: &mut Engine, s: Set) -> bool {
        if e.sp.is_none(s) {
            return false;
        }
        let from = e.sp.forget(s, &[DST, PROTO, DPORT, SPORT, EST, IIF, OIF]);
        self.nets.iter().any(|n| e.sp.and(*n, from) == *n)
    }
}

fn list(l: &[(&u16, &&str)]) -> String {
    let s: Vec<_> = l.iter().take(4).map(|(p, w)| format!("{w} ({p})")).collect();
    s.join(", ") + &if l.len() > 4 { format!(" and {} more", l.len() - 4) } else { String::new() }
}

/// What the outside can reach that it should not.
fn exposure(e: &mut Engine, world: &World, wanted: &[(usize, Set)]) -> Vec<Finding> {
    let mut out = vec![];
    let net = e.net;
    for c in (0..net.nodes.len()).filter(|n| net.nodes[*n].kind == Kind::Cloud) {
        let src = e.home(Start::Node(c));
        let mut got: BTreeMap<usize, Vec<End>> = BTreeMap::new();
        for x in e.send(Start::Node(c), src) {
            if let Fate::Accepted(n) = x.fate
                && net.nodes[n].kind != Kind::Cloud
                && !net.nodes[n].synthetic
            {
                got.entry(n).or_default().push(x);
            }
        }
        for (n, ends) in got {
            let node = &net.nodes[n];
            // What an assertion asks for is on purpose.
            let mut fine = e.sp.none();
            for (d, s) in wanted {
                if *d == n {
                    fine = e.sp.or(fine, *s);
                }
            }
            let mut names: Vec<(&u16, &&str)> = vec![];
            let mut show = None;
            let mut level = Level::Warning;
            let cur = union(e, ends.iter().map(|x| x.flow.cur).collect::<Vec<_>>());
            let cur = e.sp.minus(cur, fine);
            if node.sensitive && !e.sp.is_none(cur) {
                level = Level::Error;
                show = Some(cur);
            } else {
                for (i, (p, what, s)) in world.ports.iter().enumerate() {
                    let hit = e.sp.and(cur, *s);
                    if world.wide(e, hit) {
                        names.push((*p, *what));
                        if i < DATA.len() {
                            level = Level::Error;
                        }
                        show.get_or_insert(hit);
                    }
                }
            }
            let Some(hit) = show else { continue };
            let what = if names.is_empty() {
                e.sp.blocks(hit, 1).0.first().map(|b| b.service()).unwrap_or_default()
            } else {
                list(&names)
            };
            let mut f = Finding::new("exposed", level, format!("{} can connect to {} on {}", net.nodes[c].name, node.name, what))
                .node(&node.name)
                .fix("limit the source addresses, or assert that it is reachable if that is what you want");
            let mut orig = e.sp.none();
            for x in &ends {
                let near = e.sp.and(x.flow.cur, hit);
                let o = narrow_back(e, x, near);
                orig = e.sp.or(orig, o);
            }
            if let Some(p) = e.sp.pick(orig) {
                f.packet = Some(p.to_string());
                let ends = e.explain(Start::Node(c), &p);
                if let Some(r) = ends.iter().find(|x| x.fate.delivered()).and_then(|x| e.let_through(x)) {
                    let (rule, line) = e.rule_text(r);
                    f.file = net.chains[r.chain].file.clone();
                    f.line = line;
                    f.rule = rule;
                }
            }
            out.push(f);
        }
    }
    out
}

#[derive(Clone, Debug, Serialize)]
pub struct TraceHop {
    pub node: String,
    #[serde(rename = "in", skip_serializing_if = "String::is_empty")]
    pub iif: String,
    #[serde(rename = "out", skip_serializing_if = "String::is_empty")]
    pub oif: String,
    /// The packet as it arrives here.
    pub packet: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<RuleRef>,
}

#[derive(Clone, Debug, Serialize)]
pub struct TraceEnd {
    pub delivered: bool,
    pub result: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<RuleRef>,
    pub hops: Vec<TraceHop>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Trace {
    pub packet: String,
    pub from: String,
    pub ends: Vec<TraceEnd>,
}

/// Reads `tcp SOURCE DESTINATION PORT [SOURCE PORT]`.
pub fn packet(s: &str) -> Result<Packet, String> {
    let w: Vec<&str> = s.split_whitespace().collect();
    let usage = "a packet is written \"tcp SOURCE DESTINATION PORT\"";
    let [proto, src, dst, ports @ ..] = &w[..] else { return Err(usage.into()) };
    let port = |i: usize, or: u16| ports.get(i).map_or(Ok(or), |p| p.parse().map_err(|_| usage.to_string()));
    let ip = |s: &str| s.parse().map_err(|_| format!("`{s}` is not an address"));
    let proto = proto_number(proto).ok_or(usage)?;
    let p = Packet { src: ip(src)?, dst: ip(dst)?, proto, dport: port(0, 0)?, sport: port(1, 50000)? };
    if p.src.is_ipv4() != p.dst.is_ipv4() { Err("the two addresses are of different families".into()) } else { Ok(p) }
}

/// Follows each packet of a list, one in a line. Routes and chains are prepared only once.
pub fn traces(net: &Network, list: &str) -> Result<Vec<Trace>, String> {
    let mut e = Engine::new(net);
    let mut out = vec![];
    for (i, l) in list.lines().map(str::trim).enumerate().filter(|l| !l.1.is_empty() && !l.1.starts_with('#')) {
        let one = packet(l).and_then(|p| follow(&mut e, &p));
        out.push(one.map_err(|m| if list.trim().contains('\n') { format!("packet {}: {m}", i + 1) } else { m })?);
    }
    if out.is_empty() { Err("there is no packet to follow".into()) } else { Ok(out) }
}

/// Follows one packet, step by step.
pub fn trace(net: &Network, p: &Packet) -> Result<Trace, String> {
    follow(&mut Engine::new(net), p)
}

fn follow(e: &mut Engine, p: &Packet) -> Result<Trace, String> {
    let net = e.net;
    let from =
        sources(e, &Endpoint::Nets(vec![p.src.into()])).into_iter().next().ok_or("no node or subnet has the source address")?;
    let ends = e.explain(from.0, p);
    let mut out = vec![];
    for x in ends.into_iter().filter(|x| x.fate != Fate::Unsent) {
        let mut hops = vec![];
        for h in &x.flow.hops {
            let node = &net.nodes[h.node];
            let name = |i: Option<usize>| i.map(|i| node.ifaces[i].name.clone()).unwrap_or_default();
            let rules = h.rules.iter().map(|r| e.rule_text(*r)).map(|(rule, line)| RuleRef { rule, line }).collect();
            let packet = e.sp.pick(h.cur_in).map(|p| p.to_string()).unwrap_or_default();
            hops.push(TraceHop { node: node.name.clone(), iif: name(h.iif), oif: name(h.oif), packet, rules });
        }
        out.push(TraceEnd { delivered: x.fate.delivered(), result: e.fate_text(&x.fate), rule: rule_ref(e, &x.fate), hops });
    }
    Ok(Trace { packet: p.to_string(), from: e.start_name(from.0), ends: out })
}
