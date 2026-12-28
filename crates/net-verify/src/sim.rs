//! Sends whole sets of packets through the network at once and records where every one of them ends up.

use crate::route::{self, Routes};
use crate::space::*;
use net_core::*;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RuleId {
    pub chain: usize,
    /// `None` is the policy at the end of the chain.
    pub rule: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fate {
    /// Received by this node.
    Accepted(usize),
    /// Handed to a subnet where no described host has that address: (node, interface) that sends it there.
    Subnet(usize, usize),
    Denied(usize, RuleId),
    NoRoute(usize),
    NullRoute(usize),
    /// Next hop that nobody has.
    NoNeighbor(usize, IpAddr),
    /// Reached a host that is not the destination.
    NotARouter(usize),
    Loop(usize),
    /// The sender would not send this at all.
    Unsent,
}

impl Fate {
    pub fn delivered(&self) -> bool {
        matches!(self, Self::Accepted(_) | Self::Subnet(..))
    }
}

#[derive(Clone, Debug)]
pub struct Hop {
    pub node: usize,
    pub iif: Option<usize>,
    pub oif: Option<usize>,
    /// The packets as they arrive, as the filters see them, and as they leave.
    pub cur_in: Set,
    pub mid: Set,
    dnat: Vec<Field>,
    snat: Vec<Field>,
    /// Rules that let the packet pass; only filled in when explaining.
    pub rules: Vec<RuleId>,
}

#[derive(Clone, Debug)]
pub struct Flow {
    /// As the sender sent them.
    pub orig: Set,
    /// As they are now.
    pub cur: Set,
    masked: Vec<Field>,
    pub hops: Vec<Hop>,
}

impl Flow {
    /// The fields that no longer say what the sender wrote.
    pub fn rewritten(&self) -> &[Field] {
        &self.masked
    }
}

#[derive(Clone, Debug)]
pub struct End {
    pub fate: Fate,
    pub flow: Flow,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Start {
    Node(usize),
    /// Somebody on this wire that nobody described.
    Segment(usize),
}

#[derive(Clone, Copy)]
enum Port<'a> {
    Known(&'a str),
    Absent,
    /// Any interface: the answer depends on the packet's interface field.
    Any,
}

#[derive(Clone, Copy)]
struct Look<'a> {
    node: usize,
    iif: Port<'a>,
    oif: Port<'a>,
    /// `None`: the answer depends on the packet's field.
    est: Option<bool>,
    /// Whether this device rewrote the destination or the source of the connection.
    dnat: Option<bool>,
    snat: Option<bool>,
    /// Looking at replies, but written down as the packets they answer: source and destination change places.
    mirror: bool,
}

#[derive(Clone, Debug)]
enum Rewrite {
    Dnat(Vec<IpNet>, Option<(u16, u16)>),
    Snat(Vec<IpNet>, Option<(u16, u16)>),
    Masquerade,
    Redirect(Option<(u16, u16)>),
}

#[derive(Default)]
struct Verdict {
    accept: Option<Set>,
    denied: Vec<(Set, RuleId)>,
    nat: Vec<(Set, Rewrite)>,
    passed: Vec<RuleId>,
}

type HopSets = Vec<(Vec<route::NextHop>, Set, bool)>;

pub struct Engine<'a> {
    pub net: &'a Network,
    pub sp: Space,
    pub segs: Vec<Segment>,
    pub of: Vec<Vec<usize>>,
    pub routes: Routes,
    chain_at: HashMap<(&'a str, &'a str), usize>,
    conds: HashMap<(usize, usize, usize, bool), (Set, bool)>,
    tables: HashMap<(usize, String, bool), HopSets>,
    /// Every packet that got as far as each rule and matched it, when chains are looked at on their own.
    pub hits: HashMap<RuleId, Set>,
    record: bool,
    explain: bool,
    ports: Vec<String>,
    families: Set,
}

struct Reply<'s> {
    /// The reply is home when it gets to this node, or to this wire.
    node: Option<usize>,
    seg: Option<usize>,
    /// Devices that saw the connection open, and what they rewrote in it.
    seen: &'s HashSet<usize>,
    dnat: &'s HashSet<usize>,
    snat: &'s HashSet<usize>,
}

impl<'a> Engine<'a> {
    pub fn new(net: &'a Network) -> Self {
        Self::with(net, Space::new())
    }

    /// Uses an existing space, so that sets of two networks can be compared.
    pub fn with(net: &'a Network, mut sp: Space) -> Self {
        let (segs, of) = net.segments();
        let routes = route::compute(net, &segs, &of);
        let chain_at = net.chains.iter().enumerate().map(|(i, c)| ((c.scope.as_str(), c.name.as_str()), i)).collect();
        // Interface numbers: 0 is any interface that no rule and no node names.
        let mut ports: Vec<String> = net.nodes.iter().flat_map(|n| n.ifaces.iter().map(|i| i.name.clone())).collect();
        for c in net.chains.iter().flat_map(|c| &c.rules).flat_map(|r| &r.conds) {
            if let Cond::Iif(l, _) | Cond::Oif(l, _) = c {
                ports.extend(l.iter().cloned());
            }
        }
        ports.sort();
        ports.dedup();
        ports.truncate(255);
        let v6 = net.nodes.iter().flat_map(|n| n.addrs()).any(|a| a.addr().is_ipv6());
        let v4 = !v6 || net.nodes.iter().flat_map(|n| n.addrs()).any(|a| a.addr().is_ipv4());
        let families = match (v4, v6) {
            (true, true) => sp.all(),
            (_, v6) => sp.family(v6),
        };
        Self {
            net,
            sp,
            segs,
            of,
            routes,
            chain_at,
            conds: HashMap::new(),
            tables: HashMap::new(),
            hits: HashMap::new(),
            record: false,
            explain: false,
            ports,
            families,
        }
    }

    pub fn port_name(&self, id: u128) -> &str {
        if id == 0 { "other" } else { self.ports.get(id as usize - 1).map_or("other", |s| s) }
    }

    // ---- Chains ----

    fn port_match(pattern: &str, name: &str) -> bool {
        match pattern.strip_suffix(['+', '*']) {
            Some(p) => name.starts_with(p),
            None => pattern == name,
        }
    }

    /// `Ok` when the answer is the same for every packet, `Err` with the set otherwise.
    fn port_cond(&mut self, f: Field, port: Port, names: &[String], neg: bool) -> Result<bool, Set> {
        match port {
            Port::Known(n) => Ok(names.iter().any(|p| Self::port_match(p, n)) != neg),
            Port::Absent => Ok(neg),
            Port::Any => {
                let ids: Vec<usize> =
                    (0..self.ports.len()).filter(|i| names.iter().any(|p| Self::port_match(p, &self.ports[*i]))).collect();
                let mut s = self.sp.none();
                for i in ids {
                    let v = self.sp.value(f, i as u128 + 1);
                    s = self.sp.or(s, v);
                }
                Err(if neg { self.sp.not(s) } else { s })
            }
        }
    }

    fn own_addrs(&mut self, node: usize, f: Field) -> Set {
        let l: Vec<IpNet> = self.net.nodes[node].addrs().map(|a| IpNet::from(a.addr())).collect();
        self.sp.nets(f, &l)
    }

    /// The packets a rule matches, and whether that is only a guess.
    fn rule_set(&mut self, id: (usize, usize), look: Look) -> Option<(Set, bool)> {
        let rule = &self.net.chains[id.0].rules[id.1];
        let (mut extra, mut maybe) = (self.sp.all(), false);
        for c in &rule.conds {
            let r = match c {
                Cond::Iif(l, neg) => self.port_cond(IIF, look.iif, l, *neg),
                Cond::Oif(l, neg) => self.port_cond(OIF, look.oif, l, *neg),
                Cond::State { new, established } => match look.est {
                    Some(true) => Ok(*established),
                    Some(false) => Ok(*new),
                    None => Err(match (new, established) {
                        (true, true) => self.sp.all(),
                        (false, false) => self.sp.none(),
                        (_, e) => self.sp.value(EST, *e as u128),
                    }),
                },
                Cond::Translated { dst, neg } => match if *dst { look.dnat } else { look.snat } {
                    Some(x) => Ok(x != *neg),
                    // Not known here; `alone` looks at the rule by itself.
                    None => {
                        maybe = true;
                        continue;
                    }
                },
                _ => continue,
            };
            match r {
                Ok(true) => {}
                Ok(false) => return None,
                Err(s) => extra = self.sp.and(extra, s),
            }
        }
        let key = (id.0, id.1, look.node, look.mirror);
        let (s, guess) = match self.conds.get(&key) {
            Some(x) => *x,
            None => {
                let (src, dst, sport, dport) = if look.mirror { (DST, SRC, DPORT, SPORT) } else { (SRC, DST, SPORT, DPORT) };
                let (mut s, mut guess) = (self.sp.all(), false);
                for c in &rule.conds {
                    let (t, neg) = match c {
                        Cond::Src(l, neg) => (self.sp.nets(src, l), *neg),
                        Cond::Dst(l, neg) => (self.sp.nets(dst, l), *neg),
                        Cond::Sport(l, neg) => (self.sp.ports(sport, l), *neg),
                        Cond::Dport(l, neg) => (self.sp.ports(dport, l), *neg),
                        Cond::Proto(l, neg) => {
                            let mut t = self.sp.none();
                            for p in l {
                                let v = self.sp.value(PROTO, *p as u128);
                                t = self.sp.or(t, v);
                            }
                            (t, *neg)
                        }
                        Cond::SrcLocal(neg) | Cond::DstLocal(neg) => {
                            if look.node == usize::MAX || self.net.nodes[look.node].ifaces.is_empty() {
                                guess = true;
                                continue;
                            }
                            (self.own_addrs(look.node, if matches!(c, Cond::SrcLocal(_)) { src } else { dst }), *neg)
                        }
                        Cond::Unknown(_) => {
                            guess = true;
                            continue;
                        }
                        Cond::Iif(..) | Cond::Oif(..) | Cond::State { .. } | Cond::Translated { .. } => continue,
                    };
                    let t = if neg { self.sp.not(t) } else { t };
                    s = self.sp.and(s, t);
                }
                self.conds.insert(key, (s, guess));
                (s, guess)
            }
        };
        Some((self.sp.and(s, extra), guess || maybe))
    }

    /// Runs packets through a chain. What comes back is what returned to the caller undecided.
    fn chain(&mut self, c: usize, set: Set, look: Look, depth: u8, v: &mut Verdict) -> Set {
        let chain = &self.net.chains[c];
        let mut rem = set;
        let mut ret = self.sp.none();
        if let Some(v6) = chain.v6 {
            let mine = self.sp.family(v6);
            ret = self.sp.minus(rem, mine);
            rem = self.sp.and(rem, mine);
        }
        if chain.stateful {
            match look.est {
                Some(true) => return set,
                Some(false) => {}
                None => {
                    let new = self.sp.value(EST, 0);
                    let old = self.sp.minus(rem, new);
                    ret = self.sp.or(ret, old);
                    rem = self.sp.and(rem, new);
                }
            }
        }
        for (i, rule) in chain.rules.iter().enumerate() {
            if self.sp.is_none(rem) {
                break;
            }
            let Some((s, guess)) = self.rule_set((c, i), look) else { continue };
            let mut hit = self.sp.and(rem, s);
            // An IPv6 target does nothing to an IPv4 packet: it goes on to the next rule.
            if let Action::Dnat(to, _) | Action::Snat(to, _) = &rule.action
                && let Some(first) = to.first()
                && to.iter().all(|n| n.addr().is_ipv6() == first.addr().is_ipv6())
            {
                let mine = self.sp.family(first.addr().is_ipv6());
                hit = self.sp.and(hit, mine);
            }
            if self.sp.is_none(hit) {
                continue;
            }
            let id = RuleId { chain: c, rule: Some(i) };
            if self.record {
                let old = self.hits.get(&id).copied().unwrap_or(self.sp.none());
                let new = self.sp.or(old, hit);
                self.hits.insert(id, new);
            }
            if self.explain && !matches!(rule.action, Action::Drop | Action::Reject) {
                v.passed.push(id);
            }
            // A match that cannot be judged may go either way, so the packets also carry on.
            if !guess {
                rem = self.sp.minus(rem, hit);
            }
            match &rule.action {
                Action::Accept => {
                    let a = v.accept.unwrap_or(self.sp.none());
                    v.accept = Some(self.sp.or(a, hit));
                }
                Action::Drop | Action::Reject => v.denied.push((hit, id)),
                Action::Return => ret = self.sp.or(ret, hit),
                Action::Continue => rem = self.sp.or(rem, hit),
                Action::Jump(to) | Action::Goto(to) => {
                    let back = match self.chain_at.get(&(chain.scope.as_str(), to.as_str())) {
                        Some(&t) if depth < 16 => self.chain(t, hit, look, depth + 1, v),
                        _ => hit,
                    };
                    if matches!(rule.action, Action::Jump(_)) {
                        rem = self.sp.or(rem, back);
                    } else {
                        ret = self.sp.or(ret, back);
                    }
                }
                Action::Dnat(n, p) => v.nat.push((hit, Rewrite::Dnat(n.clone(), *p))),
                Action::Snat(n, p) => v.nat.push((hit, Rewrite::Snat(n.clone(), *p))),
                Action::Masquerade => v.nat.push((hit, Rewrite::Masquerade)),
                Action::Redirect(p) => v.nat.push((hit, Rewrite::Redirect(*p))),
            }
        }
        rem = self.sp.or(rem, ret);
        if let Some(p) = &chain.policy
            && !self.sp.is_none(rem)
        {
            let id = RuleId { chain: c, rule: None };
            // Packets the chain never looked at (other family, replies) are not subject to its policy.
            let mut judged = rem;
            if let Some(v6) = chain.v6 {
                let mine = self.sp.family(v6);
                judged = self.sp.and(judged, mine);
            }
            if chain.stateful && look.est.is_none() {
                let new = self.sp.value(EST, 0);
                judged = self.sp.and(judged, new);
            }
            if p.is_deny() {
                if !self.sp.is_none(judged) {
                    v.denied.push((judged, id));
                }
                rem = self.sp.minus(rem, judged);
            } else if self.explain {
                v.passed.push(id);
            }
        }
        rem
    }

    /// Runs the chains of one hook in turn. Gives what passes all of them.
    fn hook(&mut self, chains: &[usize], set: Set, look: Look, denied: &mut Vec<(Set, RuleId)>, passed: &mut Vec<RuleId>) -> Set {
        let mut cur = set;
        for &c in chains {
            if self.sp.is_none(cur) {
                break;
            }
            let mut v = Verdict::default();
            let back = self.chain(c, cur, look, 0, &mut v);
            let a = v.accept.unwrap_or(self.sp.none());
            cur = self.sp.or(a, back);
            for (s, _) in &v.nat {
                cur = self.sp.or(cur, *s);
            }
            denied.extend(v.denied);
            passed.extend(v.passed);
        }
        cur
    }

    /// Looks at every chain on its own, with every packet there is, and fills in `hits`.
    pub fn survey(&mut self) {
        self.record = true;
        let all = self.sp.all();
        for (n, node) in self.net.nodes.iter().enumerate() {
            let h = &node.hooks;
            for (list, i, o) in [
                (&h.prerouting, Port::Any, Port::Absent),
                (&h.input, Port::Any, Port::Absent),
                (&h.forward, Port::Any, Port::Any),
                (&h.output, Port::Absent, Port::Any),
                (&h.postrouting, Port::Absent, Port::Any),
            ] {
                for c in list {
                    let look = Look { node: n, iif: i, oif: o, est: None, dnat: None, snat: None, mirror: false };
                    self.chain(*c, all, look, 0, &mut Verdict::default());
                }
            }
            for f in &node.ifaces {
                for c in f.acl_in.iter().chain(&f.acl_out) {
                    let look = Look { node: n, iif: Port::Any, oif: Port::Any, est: None, dnat: None, snat: None, mirror: false };
                    self.chain(*c, all, look, 0, &mut Verdict::default());
                }
            }
        }
        self.record = false;
    }

    /// The new connections that a hook lets through, whatever the interface.
    pub fn policy(&mut self, node: usize, hook: &str) -> Set {
        let h = &self.net.nodes[node].hooks;
        let (list, i, o) = match hook {
            "input" => (&h.input, Port::Any, Port::Absent),
            "output" => (&h.output, Port::Absent, Port::Any),
            _ => (&h.forward, Port::Any, Port::Any),
        };
        let look = Look { node, iif: i, oif: o, est: Some(false), dnat: None, snat: None, mirror: false };
        let all = self.sp.all();
        self.hook(list, all, look, &mut vec![], &mut vec![])
    }

    /// What one rule matches on its own.
    pub fn alone(&mut self, chain: usize, rule: usize, node: usize) -> (Set, bool) {
        let look = Look { node, iif: Port::Any, oif: Port::Any, est: None, dnat: None, snat: None, mirror: false };
        self.rule_set((chain, rule), look).unwrap_or((self.sp.none(), false))
    }

    // ---- Walking ----

    fn narrow(&mut self, f: &Flow, cur: Set) -> Flow {
        let orig = if f.masked.is_empty() {
            // Nothing was rewritten, so the packets still are what they were.
            cur
        } else {
            let back = self.sp.forget(cur, &f.masked);
            self.sp.and(f.orig, back)
        };
        Flow { orig, cur, masked: f.masked.clone(), hops: f.hops.clone() }
    }

    fn end(&mut self, ends: &mut Vec<End>, f: &Flow, cur: Set, fate: Fate) {
        if !self.sp.is_none(cur) {
            let flow = self.narrow(f, cur);
            if !self.sp.is_none(flow.orig) {
                ends.push(End { fate, flow });
            }
        }
    }

    /// Filters a flow; what is refused ends here.
    fn filter(&mut self, chains: &[usize], f: Flow, look: Look, ends: &mut Vec<End>) -> Option<Flow> {
        if chains.is_empty() {
            return Some(f);
        }
        let (mut denied, mut passed) = (vec![], vec![]);
        let cur = self.hook(chains, f.cur, look, &mut denied, &mut passed);
        for (s, id) in denied {
            self.end(ends, &f, s, Fate::Denied(look.node, id));
        }
        if self.sp.is_none(cur) {
            return None;
        }
        let mut g = if cur == f.cur { f } else { self.narrow(&f, cur) };
        if let Some(h) = g.hops.last_mut() {
            h.rules.extend(passed);
        }
        Some(g)
    }

    /// Runs chains that may rewrite addresses. Each rewrite makes a flow of its own.
    fn translate(&mut self, chains: &[usize], f: Flow, look: Look, out_iface: Option<usize>, ends: &mut Vec<End>) -> Vec<Flow> {
        let mut flows = vec![f];
        for &c in chains {
            let mut next = vec![];
            for f in flows {
                let mut v = Verdict::default();
                let back = self.chain(c, f.cur, look, 0, &mut v);
                let a = v.accept.unwrap_or(self.sp.none());
                let pass = self.sp.or(a, back);
                for (s, id) in &v.denied {
                    self.end(ends, &f, *s, Fate::Denied(look.node, *id));
                }
                if !self.sp.is_none(pass) {
                    let mut g = self.narrow(&f, pass);
                    if let Some(h) = g.hops.last_mut() {
                        h.rules.extend(v.passed.iter().copied());
                    }
                    next.push(g);
                }
                for (s, how) in v.nat {
                    let mut g = self.narrow(&f, s);
                    let node = &self.net.nodes[look.node];
                    let iface_ips = |i: Option<usize>| -> Vec<IpNet> {
                        i.map(|i| node.ifaces[i].addrs.iter().map(|a| IpNet::from(a.addr())).collect()).unwrap_or_default()
                    };
                    let (nets, port, dst) = match how {
                        Rewrite::Dnat(n, p) => (n, p, true),
                        Rewrite::Snat(n, p) => (n, p, false),
                        Rewrite::Masquerade => (iface_ips(out_iface), None, false),
                        Rewrite::Redirect(p) => {
                            let i = match look.iif {
                                Port::Known(n) => node.iface(n),
                                _ => None,
                            };
                            (if i.is_some() { iface_ips(i) } else { vec!["127.0.0.1/32".parse().expect("constant")] }, p, true)
                        }
                    };
                    let mut gone = vec![];
                    let mut to = self.sp.all();
                    if !nets.is_empty() {
                        gone.push(if dst { DST } else { SRC });
                        to = self.sp.nets(if dst { DST } else { SRC }, &nets);
                    }
                    if let Some(p) = port {
                        let f = if dst { DPORT } else { SPORT };
                        gone.push(f);
                        let r = self.sp.ports(f, &[p]);
                        to = self.sp.and(to, r);
                    } else if !dst {
                        // The source port is kept when it is free and changed when it is not.
                        gone.push(SPORT);
                    }
                    let wide = self.sp.forget(g.cur, &gone);
                    g.cur = self.sp.and(wide, to);
                    if self.sp.is_none(g.cur) {
                        continue;
                    }
                    if let Some(h) = g.hops.last_mut() {
                        if dst { &mut h.dnat } else { &mut h.snat }.extend(&gone);
                        h.rules.extend(v.passed.iter().copied());
                    }
                    g.masked.extend(gone);
                    next.push(g);
                }
            }
            flows = next;
        }
        flows
    }

    /// For each choice of next hops, the packets that take it. The flag marks routes that throw packets away.
    fn table(&mut self, node: usize, vrf: &str, mirror: bool) -> HopSets {
        let key = (node, vrf.to_string(), mirror);
        if let Some(t) = self.tables.get(&key) {
            return t.clone();
        }
        let mut list: Vec<(IpNet, Vec<route::NextHop>)> =
            self.routes.fib(node, vrf).map(|f| f.iter().map(|(p, e)| (p, e.hops.clone())).collect()).unwrap_or_default();
        list.sort_by_key(|(p, _)| std::cmp::Reverse(p.prefix_len()));
        let mut taken = self.sp.none();
        let mut out: HopSets = vec![];
        for (p, hops) in list {
            let s = self.sp.net(if mirror { SRC } else { DST }, p);
            let mine = self.sp.minus(s, taken);
            taken = self.sp.or(taken, s);
            match out.iter_mut().find(|o| o.0 == hops) {
                Some(o) => o.1 = self.sp.or(o.1, mine),
                None => out.push((hops.clone(), mine, hops.is_empty())),
            }
        }
        self.tables.insert(key, out.clone());
        out
    }

    /// Everything a cloud's own hosts may use as an address: not what is inside, and not private if the cloud is public.
    pub fn outside(&mut self, cloud: usize, f: Field) -> Set {
        let mut inside: Vec<IpNet> = vec![];
        for n in self.net.nodes.iter().filter(|n| n.kind != Kind::Cloud) {
            inside.extend(n.addrs().map(|a| a.trunc()).filter(|a| a.prefix_len() > 0));
        }
        let c = &self.net.nodes[cloud];
        if c.addrs().next().is_none() || !c.addrs().all(|a| is_private(a.addr())) {
            inside.extend(private_nets());
        }
        let own = self.sp.nets(f, &inside);
        let fam = self.families;
        self.sp.minus(fam, own)
    }

    /// Sends packets from a place. `set` must already say what source addresses they have.
    pub fn send(&mut self, from: Start, set: Set) -> Vec<End> {
        let flow = Flow { orig: set, cur: set, masked: vec![], hops: vec![] };
        let mut ends = vec![];
        if !self.sp.is_none(set) {
            self.depart(from, flow, None, &mut ends);
        }
        ends
    }

    /// The same for one packet, with the rules that let it pass written down.
    pub fn explain(&mut self, from: Start, p: &Packet) -> Vec<End> {
        let s = self.sp.packet(p);
        self.explain = true;
        let e = self.send(from, s);
        self.explain = false;
        e
    }

    fn depart(&mut self, from: Start, f: Flow, re: Option<&Reply>, ends: &mut Vec<End>) {
        match from {
            Start::Node(n) => {
                let node = &self.net.nodes[n];
                if node.kind == Kind::Cloud && node.routes.is_empty() && node.bgp.is_none() {
                    return self.leave_cloud(n, f, re, ends);
                }
                let mut vrfs: Vec<&str> = node.ifaces.iter().map(|i| i.vrf.as_str()).collect();
                vrfs.sort();
                vrfs.dedup();
                // Prefer the default table; a packet of the device itself does not say which one it belongs to.
                let vrf = vrfs.first().copied().unwrap_or("").to_string();
                self.forward(n, &vrf, None, f, re, ends);
            }
            Start::Segment(s) => {
                let members = self.segs[s].members.clone();
                let mut rem = f.cur;
                let field = if re.is_some() { SRC } else { DST };
                for (m, i) in members.iter().copied() {
                    let own: Vec<IpNet> = self.net.nodes[m].ifaces[i].addrs.iter().map(|a| IpNet::from(a.addr())).collect();
                    let own = self.sp.nets(field, &own);
                    let hit = self.sp.and(rem, own);
                    rem = self.sp.minus(rem, own);
                    if !self.sp.is_none(hit) {
                        let g = self.narrow(&f, hit);
                        self.arrive(m, i, g, re, ends);
                    }
                }
                // Neighbours on the same wire need no router.
                let near: Vec<IpNet> =
                    members.iter().flat_map(|(m, i)| self.net.nodes[*m].ifaces[*i].addrs.iter().map(|a| a.trunc())).collect();
                let near = self.sp.nets(field, &near);
                let hit = self.sp.and(rem, near);
                if let Some((m, i)) = members.first() {
                    self.end(ends, &f, hit, Fate::Subnet(*m, *i));
                }
                rem = self.sp.minus(rem, near);
                let gates: Vec<_> = members.iter().copied().filter(|(m, _)| self.net.nodes[*m].kind == Kind::Router).collect();
                if self.sp.is_none(rem) {
                    return;
                }
                for (m, i) in &gates {
                    let g = self.narrow(&f, rem);
                    self.arrive(*m, *i, g, re, ends);
                }
                if gates.is_empty()
                    && let Some((m, _)) = members.first()
                {
                    self.end(ends, &f, rem, Fate::NoRoute(*m));
                }
            }
        }
    }

    /// The outside sends a packet to whichever edge device has a way to it.
    fn leave_cloud(&mut self, n: usize, mut f: Flow, re: Option<&Reply>, ends: &mut Vec<End>) {
        let mirror = re.is_some();
        let field = if mirror { SRC } else { DST };
        // The public internet has no way to private addresses, not even for replies.
        let public = !self.net.nodes[n].addrs().any(|a| is_private(a.addr()));
        if public {
            let private = self.sp.nets(field, &private_nets());
            let lost = self.sp.and(f.cur, private);
            self.end(ends, &f, lost, Fate::NoRoute(n));
            let rest = self.sp.minus(f.cur, private);
            f = self.narrow(&f, rest);
        }
        let mut rem = f.cur;
        for i in 0..self.net.nodes[n].ifaces.len() {
            let seg = self.of[n][i];
            for (m, g) in self.segs[seg].members.clone() {
                if m == n {
                    continue;
                }
                let own = self.own_addrs(m, field);
                let mut way = own;
                if self.net.nodes[m].kind == Kind::Router {
                    let vrf = self.net.nodes[m].ifaces[g].vrf.clone();
                    for (hops, s, _) in self.table(m, &vrf, mirror) {
                        if hops.iter().any(|h| self.of[m][h.iface] != seg) {
                            way = self.sp.or(way, s);
                        }
                    }
                }
                let hit = self.sp.and(f.cur, way);
                if self.sp.is_none(hit) {
                    continue;
                }
                rem = self.sp.minus(rem, hit);
                let mut flow = self.narrow(&f, hit);
                flow.hops.push(Hop {
                    node: n,
                    iif: None,
                    oif: Some(i),
                    cur_in: hit,
                    mid: hit,
                    dnat: vec![],
                    snat: vec![],
                    rules: vec![],
                });
                self.arrive(m, g, flow, re, ends);
            }
        }
        self.end(ends, &f, rem, Fate::NoRoute(n));
    }

    fn look<'b>(node: usize, i: Option<&'b str>, o: Option<&'b str>, re: Option<&Reply>) -> Look<'b> {
        let p = |x: Option<&'b str>| x.map_or(Port::Absent, Port::Known);
        Look {
            node,
            iif: p(i),
            oif: p(o),
            est: Some(re.is_some_and(|r| r.seen.contains(&node))),
            dnat: Some(re.is_some_and(|r| r.dnat.contains(&node))),
            snat: Some(re.is_some_and(|r| r.snat.contains(&node))),
            mirror: re.is_some(),
        }
    }

    fn arrive(&mut self, n: usize, iif: usize, mut f: Flow, re: Option<&Reply>, ends: &mut Vec<End>) {
        let node = &self.net.nodes[n];
        let iface = &node.ifaces[iif];
        // Been here before with the same packets: they go round for ever.
        // A device on the way that rewrote a field may have changed them, unless that field was already rewritten then:
        // the values it has now are then the only ones it could have had.
        let past = f.hops.clone();
        for (k, h) in past.iter().enumerate() {
            let fields = |l: &[Hop]| -> Vec<Field> { l.iter().flat_map(|h| h.dnat.iter().chain(&h.snat).copied()).collect() };
            let before = fields(&past[..k]);
            if h.node == n && h.iif == Some(iif) && fields(&past[k..]).iter().all(|x| before.contains(x)) {
                let again = self.sp.and(f.cur, h.cur_in);
                self.end(ends, &f, again, Fate::Loop(n));
                let rest = self.sp.minus(f.cur, again);
                if self.sp.is_none(rest) {
                    return;
                }
                f = self.narrow(&f, rest);
            }
        }
        if f.hops.len() > 64 {
            let cur = f.cur;
            return self.end(ends, &f, cur, Fate::Loop(n));
        }
        f.hops.push(Hop {
            node: n,
            iif: Some(iif),
            oif: None,
            cur_in: f.cur,
            mid: f.cur,
            dnat: vec![],
            snat: vec![],
            rules: vec![],
        });
        let look = Self::look(n, Some(&iface.name), None, re);
        let Some(f) = self.filter(&iface.acl_in, f, look, ends) else { return };
        if re.is_some_and(|r| r.node == Some(n)) {
            return ends.push(End { fate: Fate::Accepted(n), flow: f });
        }
        if node.kind == Kind::Cloud {
            return ends.push(End { fate: Fate::Accepted(n), flow: f });
        }
        // Address translation of a reply is undone by the device that did it, which is where `Reply` stops.
        let flows = if re.is_some() { vec![f] } else { self.translate(&node.hooks.prerouting, f, look, None, ends) };
        for mut f in flows {
            let mut look = look;
            if re.is_none() {
                look.dnat = Some(f.hops.last().is_some_and(|h| !h.dnat.is_empty()));
            }
            let cur = f.cur;
            if let Some(h) = f.hops.last_mut() {
                h.mid = cur;
            }
            let own = self.own_addrs(n, if re.is_some() { SRC } else { DST });
            let mine = self.sp.and(f.cur, own);
            let rest = self.sp.minus(f.cur, own);
            if !self.sp.is_none(mine) {
                let g = self.narrow(&f, mine);
                if let Some(g) = self.filter(&node.hooks.input, g, look, ends) {
                    ends.push(End { fate: Fate::Accepted(n), flow: g });
                }
            }
            if self.sp.is_none(rest) {
                continue;
            }
            if node.kind == Kind::Host {
                self.end(ends, &f, rest, Fate::NotARouter(n));
                continue;
            }
            let g = self.narrow(&f, rest);
            self.forward(n, &iface.vrf, Some(iif), g, re, ends);
        }
    }

    /// Routes packets out of a node: ones that came in by `iif`, or its own.
    fn forward(&mut self, n: usize, vrf: &str, iif: Option<usize>, mut f: Flow, re: Option<&Reply>, ends: &mut Vec<End>) {
        let node = &self.net.nodes[n];
        let mirror = re.is_some();
        if iif.is_none() {
            f.hops.push(Hop {
                node: n,
                iif: None,
                oif: None,
                cur_in: f.cur,
                mid: f.cur,
                dnat: vec![],
                snat: vec![],
                rules: vec![],
            });
        }
        let mut rem = f.cur;
        for (hops, set, _) in self.table(n, vrf, mirror) {
            let hit = self.sp.and(rem, set);
            if self.sp.is_none(hit) {
                continue;
            }
            rem = self.sp.minus(rem, hit);
            if hops.is_empty() {
                self.end(ends, &f, hit, Fate::NullRoute(n));
                continue;
            }
            for h in &hops {
                let out = &node.ifaces[h.iface];
                let mut g = self.narrow(&f, hit);
                if iif.is_none() && node.addrs().count() > 1 {
                    // A device uses the address of the interface it sends from.
                    let own: Vec<IpNet> = out.addrs.iter().map(|a| IpNet::from(a.addr())).collect();
                    let own = self.sp.nets(if mirror { DST } else { SRC }, &own);
                    let from_here = self.sp.and(g.cur, own);
                    let all_own = self.own_addrs(n, if mirror { DST } else { SRC });
                    let other = self.sp.minus(all_own, own);
                    let skip = self.sp.and(g.cur, other);
                    if !self.sp.is_none(from_here) && !mirror {
                        self.end(ends, &g, skip, Fate::Unsent);
                        let keep = self.sp.minus(g.cur, skip);
                        g = self.narrow(&g, keep);
                    }
                }
                if let Some(x) = g.hops.last_mut() {
                    x.oif = Some(h.iface);
                }
                let mut look = Self::look(n, iif.map(|i| node.ifaces[i].name.as_str()), Some(&out.name), re);
                if re.is_none() {
                    look.dnat = Some(g.hops.last().is_some_and(|h| !h.dnat.is_empty()));
                }
                let chains = if iif.is_some() { &node.hooks.forward } else { &node.hooks.output };
                let Some(g) = self.filter(chains, g, look, ends) else { continue };
                let post = Look { iif: Port::Absent, ..look };
                let flows = if mirror { vec![g] } else { self.translate(&node.hooks.postrouting, g, post, Some(h.iface), ends) };
                for g in flows {
                    if let Some(g) = self.filter(&out.acl_out, g, look, ends) {
                        self.transmit(n, h, g, re, ends);
                    }
                }
            }
        }
        self.end(ends, &f, rem, Fate::NoRoute(n));
    }

    fn transmit(&mut self, n: usize, h: &route::NextHop, f: Flow, re: Option<&Reply>, ends: &mut Vec<End>) {
        let seg = self.of[n][h.iface];
        let members: Vec<(usize, usize)> = self.segs[seg].members.iter().copied().filter(|m| *m != (n, h.iface)).collect();
        let has = |net: &Network, (m, i): (usize, usize), ip: IpAddr| net.nodes[m].ifaces[i].addrs.iter().any(|a| a.addr() == ip);
        if let Some(gw) = h.gw {
            match members.iter().find(|m| has(self.net, **m, gw)) {
                Some(&(m, i)) => self.arrive(m, i, f, re, ends),
                None => {
                    let cur = f.cur;
                    self.end(ends, &f, cur, Fate::NoNeighbor(n, gw));
                }
            }
            return;
        }
        let field = if re.is_some() { SRC } else { DST };
        let mut rem = f.cur;
        for &(m, i) in &members {
            let own: Vec<IpNet> = self.net.nodes[m].ifaces[i].addrs.iter().map(|a| IpNet::from(a.addr())).collect();
            let own = self.sp.nets(field, &own);
            let hit = self.sp.and(rem, own);
            if !self.sp.is_none(hit) {
                rem = self.sp.minus(rem, hit);
                let g = self.narrow(&f, hit);
                self.arrive(m, i, g, re, ends);
            }
        }
        if self.sp.is_none(rem) {
            return;
        }
        let near: Vec<IpNet> = self.net.nodes[n].ifaces[h.iface].addrs.iter().map(|a| a.trunc()).collect();
        let near = self.sp.nets(field, &near);
        let sub = self.sp.and(rem, near);
        self.end(ends, &f, sub, Fate::Subnet(n, h.iface));
        rem = self.sp.minus(rem, sub);
        if self.sp.is_none(rem) {
            return;
        }
        match members.iter().find(|m| self.net.nodes[m.0].kind == Kind::Cloud) {
            Some(&(m, i)) => {
                let g = self.narrow(&f, rem);
                self.arrive(m, i, g, re, ends);
            }
            None => self.end(ends, &f, rem, Fate::NoNeighbor(n, IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))),
        }
    }

    /// Follows the replies to delivered packets back to the sender. Gives the packets whose replies are lost, as they
    /// were first sent, with where and why the reply ends.
    pub fn replies(&mut self, from: Start, end: &End) -> Vec<(Set, End)> {
        let seen: HashSet<usize> = end.flow.hops.iter().map(|h| h.node).collect();
        let rewrote = |f: fn(&Hop) -> bool| -> HashSet<usize> { end.flow.hops.iter().filter(|h| f(h)).map(|h| h.node).collect() };
        let (dnat, snat) = (&rewrote(|h| !h.dnat.is_empty()), &rewrote(|h| !h.snat.is_empty()));
        let mut lost = vec![];
        // Where the reply starts, and the packets as they were when they arrived there.
        let (mut at, mut set) = match end.fate {
            Fate::Accepted(n) => (Start::Node(n), end.flow.cur),
            Fate::Subnet(n, i) => (Start::Segment(self.of[n][i]), end.flow.cur),
            _ => return vec![],
        };
        // Devices that rewrote addresses must see the reply, or it carries the wrong ones.
        let stops: Vec<usize> = (0..end.flow.hops.len())
            .rev()
            .filter(|i| !end.flow.hops[*i].dnat.is_empty() || !end.flow.hops[*i].snat.is_empty())
            .collect();
        for stop in stops.into_iter().map(Some).chain([None]) {
            let home = match (stop, from) {
                (Some(i), _) => Reply { node: Some(end.flow.hops[i].node), seg: None, seen: &seen, dnat, snat },
                (None, Start::Node(n)) => Reply { node: Some(n), seg: None, seen: &seen, dnat, snat },
                (None, Start::Segment(s)) => Reply { node: None, seg: Some(s), seen: &seen, dnat, snat },
            };
            let here = matches!((at, home.node), (Start::Node(a), Some(b)) if a == b);
            let mut home_set = self.sp.none();
            if here {
                home_set = set;
            } else {
                let f = Flow { orig: set, cur: set, masked: vec![], hops: vec![] };
                let mut ends = vec![];
                self.depart(at, f, Some(&home), &mut ends);
                for e in ends {
                    let ok = match e.fate {
                        Fate::Accepted(n) => home.node == Some(n),
                        Fate::Subnet(n, i) => home.seg == Some(self.of[n][i]),
                        Fate::Unsent => continue,
                        _ => false,
                    };
                    if ok {
                        home_set = self.sp.or(home_set, e.flow.cur);
                    } else {
                        let back = self.sp.forget(e.flow.cur, &end.flow.masked);
                        let orig = self.sp.and(end.flow.orig, back);
                        if !self.sp.is_none(orig) {
                            lost.push((orig, e));
                        }
                    }
                }
            }
            let Some(i) = stop else { break };
            // Undo the rewriting, then let the filters of that device see the reply.
            let h = &end.flow.hops[i];
            let (n, iif, oif, mid, cur_in) = (h.node, h.iif, h.oif, h.mid, h.cur_in);
            let (dnat, snat) = (h.dnat.clone(), h.snat.clone());
            let wide = self.sp.forget(home_set, &snat);
            let node = &self.net.nodes[n];
            let mut now = self.sp.and(mid, wide);
            if let (Some(i), Some(o)) = (iif, oif) {
                let look = Look {
                    node: n,
                    iif: Port::Known(&node.ifaces[o].name),
                    oif: Port::Known(&node.ifaces[i].name),
                    est: Some(true),
                    dnat: Some(!dnat.is_empty()),
                    snat: Some(!snat.is_empty()),
                    mirror: true,
                };
                let mut denied = vec![];
                now = self.hook(&node.hooks.forward, now, look, &mut denied, &mut vec![]);
                for (s, id) in denied {
                    let back = self.sp.forget(s, &end.flow.masked);
                    let orig = self.sp.and(end.flow.orig, back);
                    if !self.sp.is_none(orig) {
                        let flow = Flow { orig: s, cur: s, masked: vec![], hops: vec![] };
                        lost.push((orig, End { fate: Fate::Denied(n, id), flow }));
                    }
                }
            }
            let wide = self.sp.forget(now, &dnat);
            set = self.sp.and(cur_in, wide);
            at = Start::Node(n);
            if self.sp.is_none(set) {
                break;
            }
        }
        lost
    }

    // ---- Who is where ----

    /// Every place packets can start from.
    pub fn starts(&self) -> Vec<Start> {
        let mut out: Vec<Start> =
            (0..self.net.nodes.len()).filter(|n| self.net.nodes[*n].kind != Kind::Router).map(Start::Node).collect();
        for (s, seg) in self.segs.iter().enumerate() {
            if self.open_segment(seg) {
                out.push(Start::Segment(s));
            }
        }
        out
    }

    /// A wire with a router and room for hosts nobody described.
    fn open_segment(&self, seg: &Segment) -> bool {
        let nodes = || seg.members.iter().map(|m| self.net.nodes[m.0].kind);
        nodes().any(|k| k == Kind::Router)
            && nodes().all(|k| k != Kind::Cloud)
            && seg.members.iter().any(|(m, i)| {
                self.net.nodes[*m].ifaces[*i].addrs.iter().any(|a| a.max_prefix_len() - a.prefix_len() > 2)
            })
            // A wire between routers only is a transit link.
            && seg.members.iter().filter(|m| self.net.nodes[m.0].kind == Kind::Router).count() < 2
            && !seg.members.iter().any(|m| self.net.nodes[m.0].synthetic)
    }

    /// The source addresses that belong to a place.
    pub fn home(&mut self, s: Start) -> Set {
        match s {
            Start::Node(n) if self.net.nodes[n].kind == Kind::Cloud => self.outside(n, SRC),
            Start::Node(n) => self.own_addrs(n, SRC),
            Start::Segment(s) => {
                let (mut near, mut taken) = (vec![], vec![]);
                for (m, i) in &self.segs[s].members {
                    for a in &self.net.nodes[*m].ifaces[*i].addrs {
                        near.push(a.trunc());
                        taken.push(IpNet::from(a.addr()));
                    }
                }
                let (a, b) = (self.sp.nets(SRC, &near), self.sp.nets(SRC, &taken));
                self.sp.minus(a, b)
            }
        }
    }

    pub fn start_name(&self, s: Start) -> String {
        match s {
            Start::Node(n) => self.net.nodes[n].name.clone(),
            Start::Segment(s) => {
                let l: BTreeSet<String> = self.segs[s]
                    .members
                    .iter()
                    .flat_map(|(m, i)| self.net.nodes[*m].ifaces[*i].addrs.iter().map(|a| a.trunc().to_string()))
                    .collect();
                l.into_iter().collect::<Vec<_>>().join(",")
            }
        }
    }

    /// The rule that lets delivered packets through, as far as one rule does: the last filter rule that accepts them, and
    /// without one a translation or a default. For ends that `explain` gave.
    pub fn let_through(&self, end: &End) -> Option<RuleId> {
        let ids: Vec<RuleId> = end.flow.hops.iter().rev().flat_map(|h| h.rules.iter().rev().copied()).collect();
        let nat = |id: &RuleId| {
            self.net.nodes.iter().any(|n| n.hooks.prerouting.contains(&id.chain) || n.hooks.postrouting.contains(&id.chain))
        };
        let accept =
            |id: &&RuleId| id.rule.is_some_and(|r| self.net.chains[id.chain].rules[r].action == Action::Accept) && !nat(id);
        let source = |id: &&RuleId| {
            id.rule.is_some_and(|r| matches!(self.net.chains[id.chain].rules[r].action, Action::Dnat(..) | Action::Redirect(_)))
        };
        let first = ids.iter().find(accept).or(ids.iter().find(|id| id.rule.is_none() && !nat(id)));
        first.or(ids.iter().find(source)).copied()
    }

    pub fn rule_text(&self, id: RuleId) -> (String, u32) {
        let c = &self.net.chains[id.chain];
        match id.rule {
            Some(r) => (c.rules[r].id.clone(), c.rules[r].line),
            None => (
                format!(
                    "{} default {}",
                    c.title(),
                    if c.policy.as_ref().is_some_and(|p| p.is_deny()) { "deny" } else { "allow" }
                ),
                c.line,
            ),
        }
    }

    pub fn fate_text(&self, f: &Fate) -> String {
        let name = |n: &usize| self.net.nodes[*n].name.as_str();
        match f {
            Fate::Accepted(n) => format!("accepted by {}", name(n)),
            Fate::Subnet(n, i) => {
                let l: Vec<_> = self.net.nodes[*n].ifaces[*i].addrs.iter().map(|a| a.trunc().to_string()).collect();
                format!("delivered to {} by {}", l.join(","), name(n))
            }
            Fate::Denied(n, id) => {
                let (r, l) = self.rule_text(*id);
                let line = if l > 0 { format!(" (line {l})") } else { String::new() };
                format!("denied at {} by {r}{line}", name(n))
            }
            Fate::NoRoute(n) => format!("dropped at {}: no route", name(n)),
            Fate::NullRoute(n) => format!("dropped at {}: null route", name(n)),
            Fate::NoNeighbor(n, ip) if ip.is_unspecified() => {
                format!("dropped at {}: nobody on the wire has that address", name(n))
            }
            Fate::NoNeighbor(n, ip) => format!("dropped at {}: next hop {ip} does not exist", name(n)),
            Fate::NotARouter(n) => format!("dropped at {}: it is a host and does not forward", name(n)),
            Fate::Loop(n) => format!("goes round in a circle through {}", name(n)),
            Fate::Unsent => "never sent".into(),
        }
    }

    pub fn path_names(&self, f: &Flow) -> Vec<String> {
        f.hops.iter().map(|h| self.net.nodes[h.node].name.clone()).collect()
    }
}
