//! Which way each device sends a packet: connected, static, OSPF and BGP routes, chosen as real routers choose them.

use ipnet::{Ipv4Net, Ipv6Net};
use net_core::*;
use prefix_trie::PrefixMap;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap};
use std::net::IpAddr;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NextHop {
    pub iface: usize,
    /// The neighbour to hand the packet to; `None` means the destination itself is on the wire.
    pub gw: Option<IpAddr>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    Connected,
    Static,
    Ospf,
    Bgp,
}

#[derive(Clone, Debug)]
pub struct Entry {
    pub origin: Origin,
    pub distance: u8,
    pub metric: u32,
    /// Empty means that packets are thrown away on purpose.
    pub hops: Vec<NextHop>,
    pub line: u32,
}

#[derive(Clone, Default)]
pub struct Fib {
    v4: PrefixMap<Ipv4Net, Entry>,
    v6: PrefixMap<Ipv6Net, Entry>,
}

impl Fib {
    /// The longest matching prefix.
    pub fn lookup(&self, ip: IpAddr) -> Option<(IpNet, &Entry)> {
        match ip {
            IpAddr::V4(a) => self.v4.get_lpm(&a.into()).map(|(p, e)| (p.into(), e)),
            IpAddr::V6(a) => self.v6.get_lpm(&a.into()).map(|(p, e)| (p.into(), e)),
        }
    }
    pub fn get(&self, p: IpNet) -> Option<&Entry> {
        match p.trunc() {
            IpNet::V4(p) => self.v4.get(&p),
            IpNet::V6(p) => self.v6.get(&p),
        }
    }
    /// Keeps the better of two routes to the same prefix: lower distance, then lower metric. Equal ones share traffic.
    fn offer(&mut self, p: IpNet, e: Entry) {
        fn put<P: prefix_trie::Prefix>(m: &mut PrefixMap<P, Entry>, p: P, e: Entry) {
            match m.get_mut(&p) {
                None => {
                    m.insert(p, e);
                }
                Some(old) => match (e.distance, e.metric).cmp(&(old.distance, old.metric)) {
                    std::cmp::Ordering::Less => *old = e,
                    std::cmp::Ordering::Equal if !e.hops.is_empty() && !old.hops.is_empty() => {
                        old.hops.extend(e.hops);
                        old.hops.sort();
                        old.hops.dedup();
                    }
                    _ => {}
                },
            }
        }
        match p.trunc() {
            IpNet::V4(p) => put(&mut self.v4, p, e),
            IpNet::V6(p) => put(&mut self.v6, p, e),
        }
    }
    pub fn iter(&self) -> impl Iterator<Item = (IpNet, &Entry)> {
        self.v4.iter().map(|(p, e)| (IpNet::from(p), e)).chain(self.v6.iter().map(|(p, e)| (IpNet::from(p), e)))
    }
    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

pub struct Routes {
    /// By node and VRF.
    pub fibs: HashMap<(usize, String), Fib>,
    pub findings: Vec<Finding>,
}

impl Routes {
    pub fn fib(&self, node: usize, vrf: &str) -> Option<&Fib> {
        self.fibs.get(&(node, vrf.to_string()))
    }
}

struct Ctx<'a> {
    net: &'a Network,
    segs: &'a [Segment],
    of: &'a [Vec<usize>],
}

pub fn compute(net: &Network, segs: &[Segment], of: &[Vec<usize>]) -> Routes {
    let cx = Ctx { net, segs, of };
    let mut fibs: HashMap<(usize, String), Fib> = HashMap::new();
    let mut findings = vec![];
    for (i, n) in net.nodes.iter().enumerate() {
        for (f, iface) in n.ifaces.iter().enumerate() {
            let fib = fibs.entry((i, iface.vrf.clone())).or_default();
            for a in &iface.addrs {
                let hops = vec![NextHop { iface: f, gw: None }];
                fib.offer(*a, Entry { origin: Origin::Connected, distance: 0, metric: 0, hops, line: 0 });
            }
        }
    }
    statics(&cx, &mut fibs, &mut findings);
    ospf(&cx, &mut fibs);
    bgp(&cx, &mut fibs, &mut findings);
    Routes { fibs, findings }
}

/// The interfaces and neighbours that lead to a next-hop address, looking it up again as often as needed.
fn resolve(fib: &Fib, ip: IpAddr, depth: u8) -> Vec<NextHop> {
    let Some((_, e)) = fib.lookup(ip) else { return vec![] };
    if e.origin == Origin::Connected {
        return e.hops.iter().map(|h| NextHop { iface: h.iface, gw: Some(ip) }).collect();
    }
    if depth == 0 {
        return vec![];
    }
    let mut out = vec![];
    for h in &e.hops {
        match h.gw {
            Some(g) if g != ip => out.extend(resolve(fib, g, depth - 1)),
            _ => out.push(NextHop { iface: h.iface, gw: Some(ip) }),
        }
    }
    out
}

fn statics(cx: &Ctx, fibs: &mut HashMap<(usize, String), Fib>, findings: &mut Vec<Finding>) {
    for (i, n) in cx.net.nodes.iter().enumerate() {
        // A next hop may itself be reached by a static route, so try again until nothing changes.
        let mut left: Vec<&Route> = n.routes.iter().collect();
        loop {
            let before = left.len();
            left.retain(|r| {
                let fib = fibs.entry((i, r.vrf.clone())).or_default();
                let hops = match &r.via {
                    Via::Null => vec![],
                    Via::Iface(name) => match n.iface(name) {
                        Some(f) => vec![NextHop { iface: f, gw: None }],
                        None => return true,
                    },
                    Via::Ip(ip) => {
                        let h = resolve(fib, *ip, 8);
                        if h.is_empty() || n.owns(*ip) {
                            return true;
                        }
                        h
                    }
                };
                fib.offer(r.dst, Entry { origin: Origin::Static, distance: r.distance, metric: 0, hops, line: r.line });
                false
            });
            if left.is_empty() || left.len() == before {
                break;
            }
        }
        for r in left {
            let via = match &r.via {
                Via::Ip(a) => a.to_string(),
                Via::Iface(a) => a.clone(),
                Via::Null => "null".into(),
            };
            let mut f = Finding::new(
                "bad-next-hop",
                Level::Error,
                format!("route {} via {via} is never used: {via} is not on any subnet of {}", r.dst, n.name),
            )
            .node(&n.name)
            .fix(format!("point the route at an address in one of {}'s subnets", n.name));
            f = f.at(&r.file, r.line);
            findings.push(f);
        }
    }
}

const FAR: u32 = u32::MAX / 4;

fn ospf(cx: &Ctx, fibs: &mut HashMap<(usize, String), Fib>) {
    let nodes = &cx.net.nodes;
    let speaks = |n: usize, f: usize| if nodes[n].ospf.is_some() { nodes[n].ifaces[f].ospf } else { None };
    let mut areas = BTreeSet::new();
    let mut member: BTreeSet<(u32, usize)> = BTreeSet::new();
    for (n, node) in nodes.iter().enumerate() {
        for f in 0..node.ifaces.len() {
            if let Some(o) = speaks(n, f) {
                areas.insert(o.area);
                member.insert((o.area, n));
            }
        }
    }
    if areas.is_empty() {
        return;
    }
    // From each router, inside one area: the distance to every other router, and the first hops of the best paths.
    type Tree = BTreeMap<usize, (u32, BTreeSet<NextHop>)>;
    let spf = |area: u32, from: usize| -> Tree {
        let mut best: Tree = BTreeMap::from([(from, (0, BTreeSet::new()))]);
        let mut heap = BinaryHeap::from([Reverse((0u32, from))]);
        while let Some(Reverse((d, n))) = heap.pop() {
            if best[&n].0 < d {
                continue;
            }
            for (f, iface) in nodes[n].ifaces.iter().enumerate() {
                let Some(o) = speaks(n, f).filter(|o| o.area == area) else { continue };
                for &(m, g) in &cx.segs[cx.of[n][f]].members {
                    let peer = &nodes[m].ifaces[g];
                    if m == n || speaks(m, g).is_none_or(|p| p.area != area) || peer.vrf != iface.vrf {
                        continue;
                    }
                    let Some(gw) = peer.addrs.iter().find(|a| iface.addrs.iter().any(|b| b.contains(&a.addr()))) else {
                        continue;
                    };
                    let cost = d + o.cost;
                    let first: BTreeSet<NextHop> =
                        if n == from { BTreeSet::from([NextHop { iface: f, gw: Some(gw.addr()) }]) } else { best[&n].1.clone() };
                    match best.get_mut(&m) {
                        Some((c, _)) if *c < cost => {}
                        Some((c, h)) if *c == cost => h.extend(first),
                        _ => {
                            best.insert(m, (cost, first));
                            heap.push(Reverse((cost, m)));
                        }
                    }
                }
            }
        }
        best
    };
    let mut trees: BTreeMap<(u32, usize), Tree> = BTreeMap::new();
    for &(a, n) in &member {
        trees.insert((a, n), spf(a, n));
    }
    // What each router announces into each area: its own subnets there, with the cost of the interface.
    let mut own: BTreeMap<(u32, usize), Vec<(IpNet, u32)>> = BTreeMap::new();
    for (n, node) in nodes.iter().enumerate() {
        for (f, iface) in node.ifaces.iter().enumerate() {
            if let Some(o) = speaks(n, f) {
                own.entry((o.area, n)).or_default().extend(iface.addrs.iter().map(|a| (a.trunc(), o.cost)));
            }
        }
    }
    // The best cost of a prefix seen from a router within an area, and the hops towards it.
    type Table = BTreeMap<IpNet, (u32, BTreeSet<NextHop>)>;
    fn better(t: &mut Table, p: IpNet, c: u32, h: &BTreeSet<NextHop>) {
        match t.get_mut(&p) {
            Some((o, _)) if *o < c => {}
            Some((o, l)) if *o == c => l.extend(h.iter().cloned()),
            _ => {
                t.insert(p, (c, h.clone()));
            }
        }
    }
    let table = |a: u32, n: usize, ads: &BTreeMap<(u32, usize), Vec<(IpNet, u32)>>| -> Table {
        let mut t = Table::new();
        for (r, (d, h)) in &trees[&(a, n)] {
            if *r != n {
                for (p, c) in ads.get(&(a, *r)).into_iter().flatten() {
                    better(&mut t, *p, d.saturating_add(*c), h);
                }
            }
        }
        t
    };
    let intra: BTreeMap<(u32, usize), Table> = member.iter().map(|&(a, n)| ((a, n), table(a, n, &own))).collect();
    // Routers in the backbone and another area carry prefixes across: first into area 0, then out of it.
    let border = |n: usize| member.contains(&(0, n));
    let mut into0: BTreeMap<(u32, usize), Vec<(IpNet, u32)>> = BTreeMap::new();
    for &(a, n) in member.iter().filter(|(a, n)| *a != 0 && border(*n)) {
        let ads = into0.entry((0, n)).or_default();
        ads.extend(own.get(&(a, n)).into_iter().flatten().copied());
        ads.extend(intra[&(a, n)].iter().map(|(p, (c, _))| (*p, *c)));
    }
    let inter0: BTreeMap<usize, Table> = member.iter().filter(|(a, _)| *a == 0).map(|&(_, n)| (n, table(0, n, &into0))).collect();
    let mut out0: BTreeMap<(u32, usize), Vec<(IpNet, u32)>> = BTreeMap::new();
    for &(a, n) in member.iter().filter(|(a, n)| *a != 0 && border(*n)) {
        let ads = out0.entry((a, n)).or_default();
        ads.extend(own.get(&(0, n)).into_iter().flatten().copied());
        for (b, m) in member.iter().filter(|(b, m)| *m == n && *b != 0 && *b != a) {
            ads.extend(own.get(&(*b, *m)).into_iter().flatten().copied());
            ads.extend(intra[&(*b, *m)].iter().map(|(p, (c, _))| (*p, *c)));
        }
        ads.extend(intra[&(0, n)].iter().chain(&inter0[&n]).map(|(p, (c, _))| (*p, *c)));
    }
    // Routes from outside OSPF, announced with a fixed cost by the router that knows them.
    let mut outside: BTreeMap<usize, Vec<IpNet>> = BTreeMap::new();
    for (n, node) in nodes.iter().enumerate() {
        let Some(r) = node.ospf else { continue };
        for ((_, _), fib) in fibs.iter().filter(|((m, _), _)| *m == n) {
            for (p, e) in fib.iter() {
                let mine = own.iter().any(|((_, m), l)| *m == n && l.iter().any(|x| x.0 == p));
                if !mine && (r.statics && e.origin == Origin::Static || r.connected && e.origin == Origin::Connected) {
                    outside.entry(n).or_default().push(p);
                }
            }
        }
        // BGP is computed after OSPF; what it is configured to announce is known already.
        if r.bgp {
            outside.entry(n).or_default().extend(node.bgp.iter().flat_map(|b| b.nets.iter().copied()));
        }
    }
    for n in member.iter().map(|m| m.1).collect::<BTreeSet<_>>() {
        let mut done: BTreeSet<IpNet> =
            own.iter().filter(|((_, m), _)| *m == n).flat_map(|(_, l)| l.iter().map(|x| x.0)).collect();
        let mine: Vec<u32> = member.iter().filter(|m| m.1 == n).map(|m| m.0).collect();
        // Preference: within an area, between areas, from outside.
        let mut inner = Table::new();
        for a in &mine {
            for (p, (c, h)) in &intra[&(*a, n)] {
                better(&mut inner, *p, *c, h);
            }
        }
        let mut cross = Table::new();
        if border(n) {
            cross.extend(inter0[&n].clone());
        } else {
            for a in &mine {
                for (p, (c, h)) in table(*a, n, &out0) {
                    better(&mut cross, p, c, &h);
                }
            }
        }
        let mut ext = Table::new();
        for (r, prefixes) in &outside {
            let mut near: Option<(u32, BTreeSet<NextHop>)> = None;
            for a in &mine {
                if let Some((d, h)) = trees[&(*a, n)].get(r).filter(|_| *r != n)
                    && near.as_ref().is_none_or(|x| *d < x.0)
                {
                    near = Some((*d, h.clone()));
                }
            }
            // Another area: go where the router's own prefixes go.
            if near.is_none() && *r != n {
                near = own
                    .iter()
                    .filter(|((_, m), _)| m == r)
                    .flat_map(|(_, l)| l)
                    .filter_map(|(p, _)| cross.get(p))
                    .min_by_key(|x| x.0)
                    .cloned();
            }
            if let Some((d, h)) = near {
                for p in prefixes {
                    better(&mut ext, *p, d.min(FAR), &h);
                }
            }
        }
        for t in [inner, cross, ext] {
            for (p, (metric, hops)) in t {
                if done.insert(p)
                    && let Some(first) = hops.first()
                {
                    let vrf = nodes[n].ifaces[first.iface].vrf.clone();
                    let e = Entry { origin: Origin::Ospf, distance: 110, metric, hops: hops.into_iter().collect(), line: 0 };
                    fibs.entry((n, vrf)).or_default().offer(p, e);
                }
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
struct Path {
    asns: Vec<u32>,
    pref: u32,
    med: u32,
    next: Option<IpAddr>,
    /// Learned from another AS.
    external: bool,
    from: Option<(usize, usize)>,
    client: bool,
}

fn bgp(cx: &Ctx, fibs: &mut HashMap<(usize, String), Fib>, findings: &mut Vec<Finding>) {
    let nodes = &cx.net.nodes;
    // Sessions that come up: both ends name each other with the right AS numbers.
    let mut sessions: Vec<(usize, usize, usize, usize)> = vec![];
    for (n, node) in nodes.iter().enumerate() {
        let Some(b) = &node.bgp else { continue };
        for (i, p) in b.peers.iter().enumerate() {
            let mut why = None;
            match nodes.iter().position(|m| m.owns(p.ip)) {
                None => why = Some(format!("nobody has the address {}", p.ip)),
                Some(m) => match &nodes[m].bgp {
                    None => why = Some(format!("{} does not run BGP", nodes[m].name)),
                    Some(c) if c.asn != p.asn => why = Some(format!("{} is AS {}, not {}", nodes[m].name, c.asn, p.asn)),
                    Some(c) => match c.peers.iter().position(|q| node.owns(q.ip)) {
                        None => why = Some(format!("{} has no peer entry for {}", nodes[m].name, node.name)),
                        Some(j) if c.peers[j].asn != b.asn => {} // Reported from the other side.
                        Some(j) => {
                            let fib = fibs.get(&(n, String::new()));
                            if fib.is_none_or(|f| resolve(f, p.ip, 8).is_empty()) {
                                why = Some(format!("{} has no route to it", node.name));
                            } else {
                                sessions.push((n, i, m, j));
                            }
                        }
                    },
                },
            }
            if let Some(w) = why {
                let mut f = Finding::new(
                    "bgp-peer-down",
                    Level::Error,
                    format!("the BGP session from {} to {} does not come up: {w}", node.name, p.ip),
                )
                .node(&node.name)
                .fix("make both ends name each other's address and AS number");
                f = f.at(&p.file, p.line);
                findings.push(f);
            }
        }
    }
    if sessions.is_empty() {
        return;
    }
    let within = |l: &Option<Vec<IpNet>>, p: &IpNet| l.as_ref().is_none_or(|l| l.iter().any(|n| n.contains(p)));
    let mut own: Vec<BTreeMap<IpNet, Path>> = vec![BTreeMap::new(); nodes.len()];
    for (n, node) in nodes.iter().enumerate() {
        let Some(b) = &node.bgp else { continue };
        let fib = fibs.get(&(n, String::new()));
        let mut add = |p: IpNet| {
            own[n].insert(
                p.trunc(),
                Path { asns: vec![], pref: 100, med: 0, next: None, external: false, from: None, client: false },
            );
        };
        b.nets.iter().for_each(|p| add(*p));
        for (p, e) in fib.iter().flat_map(|f| f.iter()) {
            let r = b.redistribute;
            if r.connected && e.origin == Origin::Connected
                || r.statics && e.origin == Origin::Static
                || r.ospf && e.origin == Origin::Ospf
            {
                add(p);
            }
        }
    }
    let rank = |n: usize, p: &Path| {
        let igp = match (p.next, fibs.get(&(n, String::new()))) {
            (Some(ip), Some(f)) => f.lookup(ip).map_or(u32::MAX, |x| x.1.metric),
            _ => 0,
        };
        let id = p.from.and_then(|(m, _)| nodes[m].addrs().map(|a| a.addr()).max());
        (Reverse(p.pref), p.asns.len(), p.med, !p.external, igp, id)
    };
    // Announce, choose, and repeat until everybody is content.
    let mut best = own.clone();
    let mut settled = false;
    for _ in 0..4 * nodes.len() + 16 {
        let mut offers: Vec<BTreeMap<IpNet, Vec<Path>>> =
            own.iter().map(|o| o.iter().map(|(p, x)| (*p, vec![x.clone()])).collect()).collect();
        for &(n, i, m, j) in &sessions {
            // `m` tells `n`.
            let (rx, tx) = (nodes[n].bgp.as_ref().expect("session"), nodes[m].bgp.as_ref().expect("session"));
            let (inn, out) = (&rx.peers[i], &tx.peers[j]);
            let ebgp = rx.asn != tx.asn;
            for (p, path) in &best[m] {
                if path.from.is_some_and(|f| f.0 == n) || !within(&out.allow_out, p) || !within(&inn.allow_in, p) {
                    continue;
                }
                // What came from inside the AS is not repeated inside it, unless this is a route reflector.
                if !ebgp && path.from.is_some() && !path.external && !out.rr_client && !path.client {
                    continue;
                }
                let mut asns = path.asns.clone();
                if ebgp {
                    asns.splice(0..0, std::iter::repeat_n(tx.asn, 1 + out.prepend as usize));
                    if asns.contains(&rx.asn) {
                        continue;
                    }
                }
                let next = if ebgp || path.next.is_none() || out.next_hop_self { Some(inn.ip) } else { path.next };
                if fibs.get(&(n, String::new())).is_none_or(|f| next.is_some_and(|x| resolve(f, x, 8).is_empty())) {
                    continue;
                }
                offers[n].entry(*p).or_default().push(Path {
                    asns,
                    pref: inn.local_pref.unwrap_or(if ebgp { 100 } else { path.pref }),
                    med: if ebgp { out.med.unwrap_or(0) } else { path.med },
                    next,
                    external: ebgp,
                    from: Some((m, i)),
                    client: inn.rr_client,
                });
            }
        }
        let next: Vec<BTreeMap<IpNet, Path>> = offers
            .into_iter()
            .enumerate()
            .map(|(n, o)| {
                // A route of one's own wins over anything heard.
                o.into_iter()
                    .filter_map(|(p, l)| Some((p, l.into_iter().min_by_key(|x| (x.from.is_some(), rank(n, x)))?)))
                    .collect()
            })
            .collect();
        if next == best {
            settled = true;
            break;
        }
        best = next;
    }
    if !settled {
        findings.push(
            Finding::new(
                "bgp-unstable",
                Level::Error,
                "BGP never settles: the routers keep changing their minds, so routes depend on timing",
            )
            .fix("look for local preferences that prefer each other in a circle"),
        );
    }
    for (n, t) in best.into_iter().enumerate() {
        for (p, path) in t {
            let (Some(next), Some(fib)) = (path.next, fibs.get_mut(&(n, String::new()))) else { continue };
            let mut hops = resolve(fib, next, 8);
            hops.sort();
            hops.dedup();
            let distance = if path.external { 20 } else { 200 };
            fib.offer(p, Entry { origin: Origin::Bgp, distance, metric: 0, hops, line: 0 });
        }
    }
}

/// Finds loops and dead ends by following one address for each group of addresses that all routers treat alike.
///
/// Two addresses that lie in the same prefixes of every table are always sent the same way, so one per group is exact.
pub fn trace_all(net: &Network, segs: &[Segment], of: &[Vec<usize>], routes: &Routes) -> Vec<Finding> {
    let mut all: PrefixMap<Ipv4Net, ()> = PrefixMap::new();
    let mut all6: PrefixMap<Ipv6Net, ()> = PrefixMap::new();
    for fib in routes.fibs.values() {
        for (p, _) in fib.iter() {
            match p {
                IpNet::V4(p) => all.insert(p, ()),
                IpNet::V6(p) => all6.insert(p, ()),
            };
        }
    }
    let mut reps: Vec<(IpNet, IpAddr)> = vec![];
    for p in all.keys() {
        let kids: Vec<IpNet> = all.children(&p).map(|c| c.0).filter(|c| *c != p).map(IpNet::from).collect();
        reps.extend(uncovered(p.into(), &kids).map(|a| (p.into(), a)));
    }
    for p in all6.keys() {
        let kids: Vec<IpNet> = all6.children(&p).map(|c| c.0).filter(|c| *c != p).map(IpNet::from).collect();
        reps.extend(uncovered(p.into(), &kids).map(|a| (p.into(), a)));
    }
    let mut loops: BTreeMap<Vec<usize>, Vec<IpNet>> = BTreeMap::new();
    let mut dead: BTreeMap<(usize, usize), Vec<IpNet>> = BTreeMap::new();
    for (prefix, ip) in reps {
        // 0 not seen, 1 on the current path, 2 finished.
        let mut state: HashMap<(usize, String), u8> = HashMap::new();
        for (n, node) in net.nodes.iter().enumerate() {
            if node.kind != Kind::Router {
                continue;
            }
            for vrf in node.ifaces.iter().map(|i| i.vrf.clone()).collect::<BTreeSet<_>>() {
                let mut path = vec![];
                follow(net, segs, of, routes, prefix, ip, (n, vrf), &mut state, &mut path, &mut loops, &mut dead);
            }
        }
    }
    let show = |l: &[IpNet]| {
        let s: Vec<_> = l.iter().take(4).map(|p| p.to_string()).collect();
        s.join(", ") + &if l.len() > 4 { format!(" and {} more", l.len() - 4) } else { String::new() }
    };
    let mut out = vec![];
    for (ring, p) in loops {
        let names: Vec<_> = ring.iter().chain(ring.first()).map(|n| net.nodes[*n].name.as_str()).collect();
        let mut f = Finding::new(
            "forwarding-loop",
            Level::Error,
            format!("packets to {} go round in a circle: {}", show(&p), names.join(" -> ")),
        )
        .node(names[0])
        .fix("give one of these routers a route that leaves the circle, or a null route");
        // The first router on the circle with a route that somebody wrote down.
        let written = ring
            .iter()
            .find_map(|n| routes.fibs.iter().filter(|(k, _)| k.0 == *n).find_map(|(_, x)| written(net, *n, x, p[0].addr())));
        if let Some((file, line)) = written {
            f = f.at(file, line);
        }
        out.push(f);
    }
    for ((a, b), p) in dead {
        let written = routes.fibs.iter().filter(|(k, _)| k.0 == a).find_map(|(_, x)| written(net, a, x, p[0].addr()));
        let (file, line) = written.unwrap_or(("", 0));
        let (a, b) = (&net.nodes[a].name, &net.nodes[b].name);
        out.push(
            Finding::new(
                "blackhole",
                Level::Error,
                format!("{a} sends packets to {} to {b}, which has no route for them", show(&p)),
            )
            .node(b)
            .at(file, line)
            .fix(format!("add the missing route on {b}")),
        );
    }
    out
}

/// Where the static route that a router uses for an address is written.
fn written<'a>(net: &'a Network, node: usize, fib: &Fib, ip: IpAddr) -> Option<(&'a str, u32)> {
    let (_, e) = fib.lookup(ip).filter(|x| x.1.line > 0)?;
    let r = net.nodes[node].routes.iter().find(|r| r.line == e.line)?;
    Some((&r.file, r.line))
}

#[allow(clippy::too_many_arguments)]
fn follow(
    net: &Network,
    segs: &[Segment],
    of: &[Vec<usize>],
    routes: &Routes,
    prefix: IpNet,
    ip: IpAddr,
    at: (usize, String),
    state: &mut HashMap<(usize, String), u8>,
    path: &mut Vec<(usize, String)>,
    loops: &mut BTreeMap<Vec<usize>, Vec<IpNet>>,
    dead: &mut BTreeMap<(usize, usize), Vec<IpNet>>,
) {
    match state.get(&at) {
        Some(2) => return,
        Some(1) => {
            let from = path.iter().position(|p| *p == at).unwrap_or(0);
            let mut ring: Vec<usize> = path[from..].iter().map(|p| p.0).collect();
            // The same circle is found from each of its routers: start it at the first one.
            let least = ring.iter().enumerate().min_by_key(|x| x.1).map_or(0, |x| x.0);
            ring.rotate_left(least);
            let l = loops.entry(ring).or_default();
            if !l.contains(&prefix) {
                l.push(prefix);
            }
            return;
        }
        _ => {}
    }
    let node = &net.nodes[at.0];
    if node.kind != Kind::Router || node.owns(ip) {
        return;
    }
    let Some((found, e)) = routes.fib(at.0, &at.1).and_then(|f| f.lookup(ip)) else {
        if let Some((before, _)) = path.last() {
            // A default route into a network without one is normal at the edge; a route to a named prefix is not.
            let known = net.nodes.iter().any(|n| n.addrs().any(|a| a.trunc() == prefix));
            if prefix.prefix_len() > 0 || known {
                let l = dead.entry((*before, at.0)).or_default();
                if !l.contains(&prefix) {
                    l.push(prefix);
                }
            }
        }
        return;
    };
    let _ = found;
    state.insert(at.clone(), 1);
    path.push(at.clone());
    for h in &e.hops {
        let seg = &segs[of[at.0][h.iface]];
        let to = h.gw.unwrap_or(ip);
        if let Some(&(m, f)) =
            seg.members.iter().find(|(m, f)| *m != at.0 && net.nodes[*m].ifaces[*f].addrs.iter().any(|a| a.addr() == to))
        {
            follow(net, segs, of, routes, prefix, ip, (m, net.nodes[m].ifaces[f].vrf.clone()), state, path, loops, dead);
        }
    }
    path.pop();
    state.insert(at, 2);
}

/// An address of `p` that none of the smaller networks has.
fn uncovered(p: IpNet, kids: &[IpNet]) -> Option<IpAddr> {
    if kids.contains(&p) {
        return None;
    }
    if kids.is_empty() {
        return p.hosts().next().or(Some(p.addr()));
    }
    let halves = p.subnets(p.prefix_len() + 1).ok()?;
    for h in halves {
        let inside: Vec<IpNet> = kids.iter().filter(|k| h.contains(*k)).copied().collect();
        if let Some(a) = uncovered(h, &inside) {
            return Some(a);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_an_address_outside_the_smaller_networks() {
        let n = |s: &str| s.parse::<IpNet>().unwrap();
        assert_eq!(uncovered(n("10.0.0.0/30"), &[n("10.0.0.0/31")]), Some("10.0.0.2".parse().unwrap()));
        assert_eq!(uncovered(n("10.0.0.0/30"), &[n("10.0.0.0/31"), n("10.0.0.2/31")]), None);
    }

    #[test]
    fn longest_prefix_wins() {
        let mut f = Fib::default();
        let e = |i| Entry { origin: Origin::Static, distance: 1, metric: 0, hops: vec![NextHop { iface: i, gw: None }], line: 0 };
        f.offer("0.0.0.0/0".parse().unwrap(), e(0));
        f.offer("10.0.0.0/8".parse().unwrap(), e(1));
        f.offer("10.1.0.0/16".parse().unwrap(), e(2));
        let hop = |ip: &str| f.lookup(ip.parse().unwrap()).unwrap().1.hops[0].iface;
        assert_eq!((hop("10.1.2.3"), hop("10.2.2.3"), hop("8.8.8.8")), (2, 1, 0));
    }
}
