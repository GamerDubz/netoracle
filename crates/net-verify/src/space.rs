//! Sets of packets, held as binary decision diagrams.
//!
//! A packet is 314 bits. A BDD skips bits it does not test, so an IPv4 packet costs what a 32-bit address costs even
//! though the address fields are wide enough for IPv6.

use bddcore::prelude::*;
use net_core::{IpNet, ports_text, proto_name};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub type Set = NodeId;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Field {
    off: usize,
    width: usize,
}

const V6: Field = Field { off: 0, width: 1 };
pub const DST: Field = Field { off: 1, width: 128 };
pub const SRC: Field = Field { off: 129, width: 128 };
pub const PROTO: Field = Field { off: 257, width: 8 };
pub const DPORT: Field = Field { off: 265, width: 16 };
pub const SPORT: Field = Field { off: 281, width: 16 };
/// The packet belongs to a connection that is already open. Only used when chains are looked at on their own.
pub const EST: Field = Field { off: 297, width: 1 };
pub const IIF: Field = Field { off: 298, width: 8 };
pub const OIF: Field = Field { off: 306, width: 8 };
const BITS: usize = 314;

pub struct Space {
    m: BddManager,
    h: Vec<HeaderId>,
}

impl Default for Space {
    fn default() -> Self {
        Self::new()
    }
}

/// A block of packets: every combination of the listed ranges.
#[derive(Clone, Debug)]
pub struct Block {
    pub v6: bool,
    pub src: Vec<(u128, u128)>,
    pub dst: Vec<(u128, u128)>,
    pub proto: Vec<(u128, u128)>,
    pub dport: Vec<(u128, u128)>,
    pub sport: Vec<(u128, u128)>,
    pub iif: Vec<(u128, u128)>,
    pub oif: Vec<(u128, u128)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: u8,
    pub sport: u16,
    pub dport: u16,
}

impl std::fmt::Display for Packet {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        if matches!(self.proto, 6 | 17 | 132) {
            let b = |ip: IpAddr| if ip.is_ipv6() { format!("[{ip}]") } else { ip.to_string() };
            write!(f, "{} {}:{} -> {}:{}", proto_name(self.proto), b(self.src), self.sport, b(self.dst), self.dport)
        } else {
            write!(f, "{} {} -> {}", proto_name(self.proto), self.src, self.dst)
        }
    }
}

pub fn ip_bits(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(a) => (u32::from(a) as u128) << 96,
        IpAddr::V6(a) => a.into(),
    }
}

fn bits_ip(v: u128, v6: bool) -> IpAddr {
    if v6 { Ipv6Addr::from(v).into() } else { Ipv4Addr::from((v >> 96) as u32).into() }
}

impl Space {
    pub fn new() -> Self {
        let mut m = BddManager::new();
        let h = (0..BITS).map(|i| m.create_header(BITS - 1 - i, "")).collect();
        Self { m, h }
    }

    pub fn none(&self) -> Set {
        self.m.zero()
    }
    pub fn all(&self) -> Set {
        self.m.one()
    }
    pub fn and(&mut self, a: Set, b: Set) -> Set {
        self.m.and(a, b)
    }
    pub fn or(&mut self, a: Set, b: Set) -> Set {
        self.m.or(a, b)
    }
    pub fn not(&mut self, a: Set) -> Set {
        self.m.not(a)
    }
    pub fn minus(&mut self, a: Set, b: Set) -> Set {
        if a == self.none() || b == self.none() {
            return a;
        }
        let n = self.m.not(b);
        self.m.and(a, n)
    }
    pub fn is_none(&self, a: Set) -> bool {
        a == self.m.zero()
    }
    pub fn meets(&mut self, a: Set, b: Set) -> bool {
        let x = self.m.and(a, b);
        !self.is_none(x)
    }

    /// The packets whose field begins with the first `len` bits of `v`.
    fn cube(&mut self, f: Field, v: u128, len: usize) -> Set {
        let (zero, mut s) = (self.m.zero(), self.m.one());
        for i in (0..len).rev() {
            let h = self.h[f.off + i];
            s = if v >> (f.width - 1 - i) & 1 == 1 { self.m.create_node(h, zero, s) } else { self.m.create_node(h, s, zero) };
        }
        s
    }

    pub fn value(&mut self, f: Field, v: u128) -> Set {
        self.cube(f, v, f.width)
    }

    pub fn range(&mut self, f: Field, lo: u128, hi: u128) -> Set {
        let mut s = self.none();
        let mut at = lo;
        loop {
            // The largest aligned block that starts here and does not pass the end.
            let mut k = 0;
            while k < f.width && at >> k & 1 == 0 && at + ((1u128 << (k + 1)) - 1) <= hi {
                k += 1;
            }
            let c = self.cube(f, at, f.width - k);
            s = self.m.or(s, c);
            match at.checked_add(1 << k) {
                Some(n) if n <= hi => at = n,
                _ => return s,
            }
        }
    }

    pub fn family(&mut self, v6: bool) -> Set {
        self.cube(V6, v6 as u128, 1)
    }

    pub fn net(&mut self, f: Field, n: IpNet) -> Set {
        let c = self.cube(f, ip_bits(n.addr()), n.prefix_len() as usize);
        let v = self.family(n.addr().is_ipv6());
        self.m.and(v, c)
    }

    pub fn nets(&mut self, f: Field, n: &[IpNet]) -> Set {
        let mut s = self.none();
        for n in n {
            let c = self.net(f, *n);
            s = self.m.or(s, c);
        }
        s
    }

    pub fn ports(&mut self, f: Field, p: &[(u16, u16)]) -> Set {
        let mut s = self.none();
        for (a, b) in p {
            let r = self.range(f, *a as u128, *b as u128);
            s = self.m.or(s, r);
        }
        s
    }

    /// Forgets the value of these fields: the result has every packet that differs from one in `s` only there.
    pub fn forget(&mut self, s: Set, fields: &[Field]) -> Set {
        if fields.is_empty() {
            return s;
        }
        let gone: Vec<bool> = (0..BITS).map(|i| fields.iter().any(|f| (f.off..f.off + f.width).contains(&i))).collect();
        self.forget_in(s, &gone, &mut HashMap::new())
    }

    fn forget_in(&mut self, s: Set, gone: &[bool], memo: &mut HashMap<Set, Set>) -> Set {
        let Some((bit, lo, hi)) = self.parts(s) else { return s };
        if let Some(r) = memo.get(&s) {
            return *r;
        }
        let (a, b) = (self.forget_in(lo, gone, memo), self.forget_in(hi, gone, memo));
        let r = if gone[bit] {
            self.m.or(a, b)
        } else {
            let h = self.h[bit];
            self.m.create_node(h, a, b)
        };
        memo.insert(s, r);
        r
    }

    /// The bit a node tests, and where it goes for 0 and for 1.
    fn parts(&self, s: Set) -> Option<(usize, Set, Set)> {
        match self.m.get_node(&s)? {
            Node::NonTerminal(n) => Some((n.headerid(), n.edge(0), n.edge(1))),
            _ => None,
        }
    }

    /// One packet of the set, chosen to look ordinary: TCP before other protocols, a high source port, a host address.
    pub fn pick(&mut self, s: Set) -> Option<Packet> {
        if self.is_none(s) {
            return None;
        }
        let mut s = s;
        let likes = [
            self.family(false),
            self.value(PROTO, 6),
            self.range(SPORT, 49152, 65535),
            self.range(DPORT, 1, 65535),
            self.net(SRC, "198.51.100.7/32".parse().expect("constant")),
            self.net(DST, "198.51.100.7/32".parse().expect("constant")),
        ];
        for l in likes {
            let t = self.m.and(s, l);
            if !self.is_none(t) {
                s = t;
            }
        }
        let mut bits = vec![false; BITS];
        let mut at = s;
        while let Some((bit, lo, hi)) = self.parts(at) {
            bits[bit] = self.is_none(lo);
            at = if bits[bit] { hi } else { lo };
        }
        let get = |f: Field| bits[f.off..f.off + f.width].iter().fold(0u128, |v, b| v << 1 | *b as u128);
        let v6 = bits[0];
        let mut p = Packet {
            src: bits_ip(get(SRC), v6),
            dst: bits_ip(get(DST), v6),
            proto: get(PROTO) as u8,
            sport: get(SPORT) as u16,
            dport: get(DPORT) as u16,
        };
        // Prefer .1 over the network address when the set has both.
        for src in [true, false] {
            let mut q = p;
            let a = if src { &mut q.src } else { &mut q.dst };
            *a = match *a {
                IpAddr::V4(x) if x.octets()[3] == 0 => Ipv4Addr::from(u32::from(x) + 1).into(),
                IpAddr::V6(x) if x.segments()[7] == 0 => Ipv6Addr::from(u128::from(x) + 1).into(),
                x => x,
            };
            let c = self.packet(&q);
            if self.meets(s, c) {
                p = q;
            }
        }
        Some(p)
    }

    /// The set that holds just this packet.
    pub fn packet(&mut self, p: &Packet) -> Set {
        let parts = [
            self.net(SRC, p.src.into()),
            self.net(DST, p.dst.into()),
            self.value(PROTO, p.proto as u128),
            self.value(SPORT, p.sport as u128),
            self.value(DPORT, p.dport as u128),
        ];
        parts.into_iter().fold(self.all(), |a, b| self.m.and(a, b))
    }

    /// Splits the set by the values of one field: for each remainder, the ranges that lead to it.
    fn split(&self, s: Set, f: Field, limit: usize) -> Vec<(Set, Vec<(u128, u128)>)> {
        let mut flat: Vec<(Set, u128, u128)> = vec![];
        let mut stack = vec![(s, 0usize, 0u128)];
        while let Some((s, bit, base)) = stack.pop() {
            if self.is_none(s) {
                continue;
            }
            if flat.len() >= limit {
                break;
            }
            match self.parts(s) {
                Some((b, lo, hi)) if b < f.off + f.width => {
                    debug_assert!(b >= f.off);
                    // Bits skipped before this one can have any value: visit both.
                    let at = f.off + bit;
                    let next = |v: u128| base | v << (f.width - 1 - bit);
                    if b > at {
                        stack.push((s, bit + 1, next(1)));
                        stack.push((s, bit + 1, next(0)));
                    } else {
                        stack.push((hi, bit + 1, next(1)));
                        stack.push((lo, bit + 1, next(0)));
                    }
                }
                _ => {
                    let free = f.width - bit;
                    let end = if free >= 128 { u128::MAX } else { base | ((1u128 << free) - 1) };
                    match flat.last_mut() {
                        Some((l, _, e)) if *l == s && e.checked_add(1) == Some(base) => *e = end,
                        _ => flat.push((s, base, end)),
                    }
                }
            }
        }
        let mut out: Vec<(Set, Vec<(u128, u128)>)> = vec![];
        for (s, a, b) in flat {
            match out.iter_mut().find(|o| o.0 == s) {
                Some(o) => o.1.push((a, b)),
                None => out.push((s, vec![(a, b)])),
            }
        }
        out
    }

    /// The set as a list of blocks that do not overlap. The flag says that there were more than `limit`.
    pub fn blocks(&mut self, s: Set, limit: usize) -> (Vec<Block>, bool) {
        const ORDER: [Field; 7] = [DST, SRC, PROTO, DPORT, SPORT, IIF, OIF];
        let s = self.forget(s, &[EST]);
        let mut out = vec![];
        let mut cut = false;
        for v6 in [false, true] {
            let half = match self.parts(s) {
                Some((0, lo, hi)) => [lo, hi][v6 as usize],
                _ => s,
            };
            let mut stack = vec![(half, 0usize, vec![])];
            while let Some((s, i, sofar)) = stack.pop() {
                if self.is_none(s) {
                    continue;
                }
                if out.len() >= limit {
                    cut = true;
                    break;
                }
                if i == ORDER.len() {
                    let mut p = sofar.into_iter();
                    let mut n = || p.next().expect("one per field");
                    out.push(Block { v6, dst: n(), src: n(), proto: n(), dport: n(), sport: n(), iif: n(), oif: n() });
                    continue;
                }
                for (rest, ranges) in self.split(s, ORDER[i], 4096).into_iter().rev() {
                    let mut l: Vec<Vec<(u128, u128)>> = sofar.clone();
                    l.push(ranges);
                    stack.push((rest, i + 1, l));
                }
            }
        }
        (out, cut)
    }

    /// How many diagram nodes were made, as a measure of work.
    pub fn size(&self) -> usize {
        self.m.live_node_count()
    }
}

fn some(list: Vec<String>, max: usize) -> String {
    if list.len() > max { format!("{} +{} more", list[..max].join(","), list.len() - max) } else { list.join(",") }
}

fn ips(r: &[(u128, u128)], v6: bool) -> String {
    if r == [(0, u128::MAX)] {
        return "any".into();
    }
    let l = r.iter().flat_map(|(a, b)| net_core::range_nets(bits_ip(*a, v6), bits_ip(*b, v6)).unwrap_or_default());
    some(l.map(|n| if n.prefix_len() == n.max_prefix_len() { n.addr().to_string() } else { n.to_string() }).collect(), 4)
}

fn port_list(r: &[(u128, u128)]) -> String {
    some(r.iter().map(|(a, b)| ports_text((*a as u16, *b as u16))).collect(), 8)
}

impl Block {
    pub fn src_text(&self) -> String {
        ips(&self.src, self.v6)
    }
    pub fn dst_text(&self) -> String {
        ips(&self.dst, self.v6)
    }
    /// `tcp/443,8443`, `udp/53`, `any`.
    pub fn service(&self) -> String {
        let p = if self.proto == [(0, 255)] {
            "any".into()
        } else {
            let one = |(a, b): &(u128, u128)| match (*a, *b) {
                (a, b) if a == b => proto_name(a as u8),
                (a, b) => format!("proto {a}-{b}"),
            };
            some(self.proto.iter().map(one).collect(), 6)
        };
        let mut s = p;
        if self.dport != [(0, 65535)] {
            s += &format!("/{}", port_list(&self.dport));
        }
        if self.sport != [(0, 65535)] {
            s += &format!(" from port {}", port_list(&self.sport));
        }
        s
    }
}
