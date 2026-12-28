//! The canonical network model. Every parser produces a [`Network`]; everything else reads one.
#![forbid(unsafe_code)]

pub use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::Serialize;
use std::collections::BTreeMap;
use std::net::IpAddr;

pub const ICMP: u8 = 1;
pub const TCP: u8 = 6;
pub const UDP: u8 = 17;
pub const ICMP6: u8 = 58;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// An end system: it sends and receives, but does not forward.
    Host,
    Router,
    /// Everything outside: the internet, or another network nobody described.
    Cloud,
}

#[derive(Clone, Debug)]
pub struct Iface {
    pub name: String,
    /// Addresses with their prefix length, e.g. 10.0.1.1/24.
    pub addrs: Vec<IpNet>,
    pub vrf: String,
    /// Names the wire this interface is on. Without it, interfaces in the same subnet are connected.
    pub seg: Option<String>,
    /// Chains for packets that enter and leave through this interface.
    pub acl_in: Vec<usize>,
    pub acl_out: Vec<usize>,
    pub ospf: Option<OspfIface>,
}

impl Iface {
    pub fn new(name: impl Into<String>, addrs: Vec<IpNet>) -> Self {
        Self { name: name.into(), addrs, vrf: String::new(), seg: None, acl_in: vec![], acl_out: vec![], ospf: None }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct OspfIface {
    pub area: u32,
    pub cost: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Via {
    Ip(IpAddr),
    Iface(String),
    Null,
}

#[derive(Clone, Debug)]
pub struct Route {
    pub dst: IpNet,
    pub via: Via,
    pub distance: u8,
    pub vrf: String,
    pub file: String,
    pub line: u32,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Redistribute {
    pub connected: bool,
    pub statics: bool,
    pub ospf: bool,
    pub bgp: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Bgp {
    pub asn: u32,
    pub nets: Vec<IpNet>,
    pub redistribute: Redistribute,
    pub peers: Vec<Peer>,
}

#[derive(Clone, Debug)]
pub struct Peer {
    pub ip: IpAddr,
    pub asn: u32,
    pub local_pref: Option<u32>,
    pub med: Option<u32>,
    pub prepend: u8,
    /// Accept only prefixes inside these; `None` accepts all.
    pub allow_in: Option<Vec<IpNet>>,
    pub allow_out: Option<Vec<IpNet>>,
    pub rr_client: bool,
    pub next_hop_self: bool,
    pub file: String,
    pub line: u32,
}

/// Where chains are run, in the order Linux runs them.
#[derive(Clone, Debug, Default)]
pub struct Hooks {
    pub prerouting: Vec<usize>,
    pub input: Vec<usize>,
    pub forward: Vec<usize>,
    pub output: Vec<usize>,
    pub postrouting: Vec<usize>,
}

impl Hooks {
    pub fn all(&self) -> impl Iterator<Item = usize> + '_ {
        [&self.prerouting, &self.input, &self.forward, &self.output, &self.postrouting].into_iter().flatten().copied()
    }
}

#[derive(Clone, Debug)]
pub struct Node {
    pub name: String,
    pub kind: Kind,
    pub ifaces: Vec<Iface>,
    pub routes: Vec<Route>,
    pub ospf: Option<Redistribute>,
    pub bgp: Option<Bgp>,
    pub hooks: Hooks,
    /// Holds data that must never be reachable from outside.
    pub sensitive: bool,
    /// Made up by a parser to give a config a place to run, not written by the user.
    pub synthetic: bool,
    pub file: String,
    pub line: u32,
}

impl Node {
    pub fn new(name: impl Into<String>, kind: Kind) -> Self {
        Self {
            name: name.into(),
            kind,
            ifaces: vec![],
            routes: vec![],
            ospf: None,
            bgp: None,
            hooks: Hooks::default(),
            sensitive: false,
            synthetic: false,
            file: String::new(),
            line: 0,
        }
    }
    pub fn addrs(&self) -> impl Iterator<Item = IpNet> + '_ {
        self.ifaces.iter().flat_map(|i| i.addrs.iter().copied())
    }
    pub fn owns(&self, ip: IpAddr) -> bool {
        self.addrs().any(|a| a.addr() == ip)
    }
    pub fn iface(&self, name: &str) -> Option<usize> {
        self.ifaces.iter().position(|i| i.name == name)
    }
}

/// One condition of a rule. All conditions of a rule must hold.
#[derive(Clone, Debug, PartialEq)]
pub enum Cond {
    Src(Vec<IpNet>, bool),
    Dst(Vec<IpNet>, bool),
    Proto(Vec<u8>, bool),
    Sport(Vec<(u16, u16)>, bool),
    Dport(Vec<(u16, u16)>, bool),
    /// Interface names; a trailing `+` or `*` matches any ending. The flag negates.
    Iif(Vec<String>, bool),
    Oif(Vec<String>, bool),
    /// Whether the packet may open a connection, and whether it may belong to an open one.
    State {
        new: bool,
        established: bool,
    },
    /// The address belongs to the device that runs the rule.
    /// The device handles the connection with a rewritten destination, or source.
    Translated {
        dst: bool,
        neg: bool,
    },
    SrcLocal(bool),
    DstLocal(bool),
    /// Something this model has no notion of (rate limits, payloads). Both outcomes are followed.
    Unknown(String),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    Accept,
    Drop,
    Reject,
    Return,
    /// Does not decide anything (LOG, counters, marks).
    Continue,
    Jump(String),
    Goto(String),
    /// Rewrite the destination or the source to one of these addresses and ports.
    Dnat(Vec<IpNet>, Option<(u16, u16)>),
    Snat(Vec<IpNet>, Option<(u16, u16)>),
    /// Rewrite the source to the address of the interface the packet leaves by.
    Masquerade,
    /// Rewrite the destination to this device.
    Redirect(Option<(u16, u16)>),
}

impl Action {
    pub fn is_deny(&self) -> bool {
        matches!(self, Self::Drop | Self::Reject)
    }
}

#[derive(Clone, Debug)]
pub struct Rule {
    pub id: String,
    pub line: u32,
    pub text: String,
    pub conds: Vec<Cond>,
    pub action: Action,
}

#[derive(Clone, Debug)]
pub struct Chain {
    /// The chain's name inside its table, which jumps refer to.
    pub name: String,
    /// Jumps resolve only to chains of the same scope (device and table).
    pub scope: String,
    pub rules: Vec<Rule>,
    /// What happens at the end; `None` returns to the caller.
    pub policy: Option<Action>,
    /// Replies to allowed connections pass without being looked at.
    pub stateful: bool,
    /// The order of the rules has no meaning, as in security groups; repeated permissions are normal.
    pub additive: bool,
    /// Packets of the other family do not see this chain.
    pub v6: Option<bool>,
    pub file: String,
    pub line: u32,
}

impl Chain {
    pub fn title(&self) -> String {
        if self.scope.is_empty() { self.name.clone() } else { format!("{}/{}", self.scope, self.name) }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Endpoint {
    Any,
    Node(usize),
    Nets(Vec<IpNet>),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Service {
    pub proto: Option<u8>,
    pub ports: Option<(u16, u16)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Expect {
    Reachable,
    Blocked,
}

#[derive(Clone, Debug)]
pub struct Assertion {
    pub text: String,
    pub file: String,
    pub line: u32,
    pub src: Endpoint,
    pub dst: Endpoint,
    /// Empty means every protocol and port.
    pub services: Vec<Service>,
    pub expect: Expect,
    /// Every path must pass this node.
    pub via: Option<usize>,
    /// Do not check that replies come back.
    pub oneway: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Error,
    Warning,
    Info,
}

/// Something wrong with the configuration itself.
#[derive(Clone, Debug, Serialize)]
pub struct Finding {
    pub code: &'static str,
    pub level: Level,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub node: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub rule: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub file: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub line: u32,
    pub message: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub fix: String,
    /// Other rules or lines that cause this.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub because: Vec<RuleRef>,
    /// One packet that shows the problem.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub packet: Option<String>,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

impl Finding {
    pub fn new(code: &'static str, level: Level, message: impl Into<String>) -> Self {
        Self {
            code,
            level,
            node: String::new(),
            rule: String::new(),
            file: String::new(),
            line: 0,
            message: message.into(),
            fix: String::new(),
            because: vec![],
            packet: None,
        }
    }
    pub fn at(mut self, file: &str, line: u32) -> Self {
        self.file = file.into();
        self.line = line;
        self
    }
    pub fn node(mut self, n: &str) -> Self {
        self.node = n.into();
        self
    }
    pub fn fix(mut self, f: impl Into<String>) -> Self {
        self.fix = f.into();
        self
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RuleRef {
    pub rule: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub line: u32,
}

#[derive(Clone, Debug, Default)]
pub struct Network {
    pub nodes: Vec<Node>,
    pub chains: Vec<Chain>,
    pub groups: BTreeMap<String, Vec<IpNet>>,
    pub asserts: Vec<Assertion>,
    /// What the parsers noticed: unsupported matches, policies that select nothing.
    pub notes: Vec<Finding>,
}

/// Interfaces that can talk to each other without a router.
#[derive(Clone, Debug, Default)]
pub struct Segment {
    /// (node, interface)
    pub members: Vec<(usize, usize)>,
}

impl Network {
    pub fn node(&self, name: &str) -> Option<usize> {
        self.nodes.iter().position(|n| n.name == name)
    }

    pub fn chain(&self, scope: &str, name: &str) -> Option<usize> {
        self.chains.iter().position(|c| c.scope == scope && c.name == name)
    }

    /// Groups the interfaces into wires. The second value gives the segment of each interface of each node.
    pub fn segments(&self) -> (Vec<Segment>, Vec<Vec<usize>>) {
        let mut keys: BTreeMap<String, usize> = BTreeMap::new();
        let mut segs: Vec<Segment> = vec![];
        let mut alias: Vec<usize> = vec![];
        fn root(alias: &[usize], mut s: usize) -> usize {
            while alias[s] != s {
                s = alias[s];
            }
            s
        }
        let mut of: Vec<Vec<usize>> = vec![];
        for n in &self.nodes {
            let mut row = vec![];
            for f in &n.ifaces {
                let names: Vec<String> = match &f.seg {
                    Some(s) => vec![format!("@{s}")],
                    None => {
                        f.addrs.iter().filter(|a| a.prefix_len() < a.max_prefix_len()).map(|a| a.trunc().to_string()).collect()
                    }
                };
                let mut mine = None;
                for k in names {
                    let s = *keys.entry(k).or_insert_with(|| {
                        alias.push(alias.len());
                        alias.len() - 1
                    });
                    let s = root(&alias, s);
                    match mine {
                        None => mine = Some(s),
                        // Two subnets on one interface: both are the same wire.
                        Some(m) if m != s => alias[s] = m,
                        _ => {}
                    }
                }
                row.push(mine.unwrap_or_else(|| {
                    alias.push(alias.len());
                    alias.len() - 1
                }));
            }
            of.push(row);
        }
        let mut index: BTreeMap<usize, usize> = BTreeMap::new();
        for (n, row) in of.iter_mut().enumerate() {
            for (f, s) in row.iter_mut().enumerate() {
                let r = root(&alias, *s);
                let i = *index.entry(r).or_insert_with(|| {
                    segs.push(Segment::default());
                    segs.len() - 1
                });
                segs[i].members.push((n, f));
                *s = i;
            }
        }
        (segs, of)
    }
}

pub fn proto_name(p: u8) -> String {
    match p {
        ICMP => "icmp".into(),
        TCP => "tcp".into(),
        UDP => "udp".into(),
        ICMP6 => "icmp6".into(),
        47 => "gre".into(),
        50 => "esp".into(),
        51 => "ah".into(),
        89 => "ospf".into(),
        132 => "sctp".into(),
        n => n.to_string(),
    }
}

pub fn proto_number(s: &str) -> Option<u8> {
    Some(match s {
        "icmp" => ICMP,
        "tcp" => TCP,
        "udp" => UDP,
        "icmp6" | "icmpv6" | "ipv6-icmp" => ICMP6,
        "gre" => 47,
        "esp" => 50,
        "ah" => 51,
        "ospf" => 89,
        "sctp" => 132,
        n => n.parse().ok()?,
    })
}

/// Addresses that the public internet does not route.
pub fn private_nets() -> Vec<IpNet> {
    [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "169.254.0.0/16",
        "127.0.0.0/8",
        "0.0.0.0/8",
        "224.0.0.0/3",
    ]
    .iter()
    .chain(&["fc00::/7", "fe80::/10", "::1/128", "ff00::/8"])
    .map(|s| s.parse().expect("constant"))
    .collect()
}

pub fn is_private(ip: IpAddr) -> bool {
    private_nets().iter().any(|n| n.contains(&ip))
}

/// Parses an address or a network. A bare address becomes a /32 or /128; host bits are kept.
pub fn parse_net(s: &str) -> Option<IpNet> {
    if let Ok(n) = s.parse::<IpNet>() {
        return Some(n);
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(IpNet::from(ip));
    }
    // 10.0.0.0/255.0.0.0
    let (a, m) = s.split_once('/')?;
    IpNet::with_netmask(a.parse().ok()?, m.parse().ok()?).ok()
}

/// The networks that make up an address range.
pub fn range_nets(a: IpAddr, b: IpAddr) -> Option<Vec<IpNet>> {
    match (a, b) {
        (IpAddr::V4(a), IpAddr::V4(b)) if a <= b => Some(ipnet::Ipv4Subnets::new(a, b, 0).map(IpNet::V4).collect()),
        (IpAddr::V6(a), IpAddr::V6(b)) if a <= b => Some(ipnet::Ipv6Subnets::new(a, b, 0).map(IpNet::V6).collect()),
        _ => None,
    }
}

/// `22`, `80-90`, `80:90`, `1024:`.
pub fn parse_ports(s: &str) -> Option<(u16, u16)> {
    if let Ok(p) = s.parse() {
        return Some((p, p));
    }
    let (a, b) = s.split_once(['-', ':'])?;
    let lo = if a.is_empty() { 0 } else { a.trim().parse().ok()? };
    let hi = if b.is_empty() { 65535 } else { b.trim().parse().ok()? };
    (lo <= hi).then_some((lo, hi))
}

pub fn ports_text(p: (u16, u16)) -> String {
    match p {
        (a, b) if a == b => a.to_string(),
        (0, 65535) => "any".into(),
        (a, b) => format!("{a}-{b}"),
    }
}

impl std::fmt::Display for Service {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match (self.proto, self.ports) {
            (None, None) => write!(f, "any"),
            (None, Some(p)) => write!(f, "any/{}", ports_text(p)),
            (Some(p), None) => write!(f, "{}", proto_name(p)),
            (Some(p), Some(r)) => write!(f, "{}/{}", proto_name(p), ports_text(r)),
        }
    }
}
