//! Policies that go beyond NetworkPolicy: ClusterNetworkPolicy and its older forms, Cilium and Calico.
//!
//! Each gives a pod a list of stages. A stage decides, or passes the packet on to the next one. What a stage asks that
//! cannot be known from the files, such as a DNS name, becomes a condition that may go either way.

use crate::ParseError;
use crate::err;
use crate::k8s::{Doc, Labels, Pod, label, meta};
use crate::yaml::Node as Yaml;
use net_core::*;

/// Which pods a policy means.
#[derive(Clone, Debug, PartialEq)]
pub enum Sel {
    All,
    /// Calico's `global()`: things that are in no namespace.
    Global,
    Has(String),
    In(String, Vec<String>),
    Text(&'static str, String, String),
    Not(Box<Sel>),
    And(Vec<Sel>),
    Or(Vec<Sel>),
}

impl Sel {
    pub fn fits(&self, l: &Labels) -> bool {
        match self {
            Self::All => true,
            Self::Global => false,
            Self::Has(k) => label(l, k).is_some(),
            Self::In(k, v) => label(l, k).is_some_and(|x| v.iter().any(|v| v == x)),
            Self::Text(op, k, v) => label(l, k).is_some_and(|x| match *op {
                "contains" => x.contains(v.as_str()),
                "starts" => x.starts_with(v.as_str()),
                _ => x.ends_with(v.as_str()),
            }),
            Self::Not(s) => !s.fits(l),
            Self::And(s) => s.iter().all(|s| s.fits(l)),
            Self::Or(s) => s.iter().any(|s| s.fits(l)),
        }
    }

    /// The labels that something must have to fit, as far as the selector names them one by one.
    fn wants(&self) -> Labels {
        match self {
            Self::In(k, v) if v.len() == 1 => vec![(k.clone(), v[0].clone())],
            Self::And(s) => s.iter().flat_map(|s| s.wants()).collect(),
            _ => vec![],
        }
    }

    fn names(&self, f: &dyn Fn(&str) -> bool) -> bool {
        match self {
            Self::All | Self::Global => false,
            Self::Has(k) | Self::In(k, _) | Self::Text(_, k, _) => f(k),
            Self::Not(s) => s.names(f),
            Self::And(s) | Self::Or(s) => s.iter().any(|s| s.names(f)),
        }
    }
}

/// A Kubernetes label selector; an empty one matches everything. Cilium writes where a label comes from before its key.
pub fn labels_of(sel: &Yaml) -> Sel {
    let key = |k: &str| k.strip_prefix("k8s:").or(k.strip_prefix("any:")).unwrap_or(k).to_string();
    let mut l = vec![];
    for (k, v) in sel.get("matchLabels").map() {
        l.push(Sel::In(key(k), vec![v.str().unwrap_or("").into()]));
    }
    for e in sel.get("matchExpressions").list() {
        let k = key(e.get("key").str().unwrap_or(""));
        let v = || e.get("values").list().iter().filter_map(|x| x.str().map(String::from)).collect();
        l.push(match e.get("operator").str().unwrap_or("") {
            "In" => Sel::In(k, v()),
            "NotIn" => Sel::Not(Box::new(Sel::In(k, v()))),
            "Exists" => Sel::Has(k),
            "DoesNotExist" => Sel::Not(Box::new(Sel::Has(k))),
            _ => Sel::Or(vec![]),
        });
    }
    if l.is_empty() { Sel::All } else { Sel::And(l) }
}

/// Calico's selector language: `role == 'db' && !has(old)`.
pub fn expression(s: &str) -> Result<Sel, String> {
    let mut words = vec![];
    let mut c = s.chars().peekable();
    while let Some(&x) = c.peek() {
        if x.is_whitespace() {
            c.next();
        } else if x == '"' || x == '\'' {
            c.next();
            let mut t = String::from("'");
            loop {
                match c.next() {
                    Some(q) if q == x => break,
                    Some(q) => t.push(q),
                    None => return Err(format!("`{s}` has a quote with no end")),
                }
            }
            words.push(t);
        } else if x.is_alphanumeric() || "-_./".contains(x) {
            let mut t = String::new();
            while let Some(q) = c.next_if(|q| q.is_alphanumeric() || "-_./".contains(*q)) {
                t.push(q);
            }
            words.push(t);
        } else {
            c.next();
            let two = matches!((x, c.peek()), ('=', Some('=')) | ('!', Some('=')) | ('&', Some('&')) | ('|', Some('|')));
            words.push(if two { format!("{x}{}", c.next().unwrap_or(' ')) } else { x.into() });
        }
    }
    let mut p = Words { l: words, at: 0 };
    if p.l.is_empty() {
        return Ok(Sel::All);
    }
    match p.or(0) {
        Some(r) if p.at == p.l.len() => Ok(r),
        _ => Err(format!("cannot read the selector `{s}`")),
    }
}

struct Words {
    l: Vec<String>,
    at: usize,
}

impl Words {
    fn take(&mut self, w: &str) -> bool {
        let yes = self.l.get(self.at).is_some_and(|x| x == w);
        self.at += yes as usize;
        yes
    }
    fn next(&mut self) -> Option<String> {
        self.at += 1;
        self.l.get(self.at - 1).cloned()
    }
    fn text(&mut self) -> Option<String> {
        self.next()?.strip_prefix('\'').map(String::from)
    }
    fn or(&mut self, depth: u8) -> Option<Sel> {
        let mut l = vec![self.and(depth)?];
        while self.take("||") {
            l.push(self.and(depth)?);
        }
        Some(if l.len() == 1 { l.remove(0) } else { Sel::Or(l) })
    }
    fn and(&mut self, depth: u8) -> Option<Sel> {
        let mut l = vec![self.one(depth)?];
        while self.take("&&") {
            l.push(self.one(depth)?);
        }
        Some(if l.len() == 1 { l.remove(0) } else { Sel::And(l) })
    }
    fn one(&mut self, depth: u8) -> Option<Sel> {
        if depth > 32 {
            return None;
        }
        if self.take("!") {
            return Some(Sel::Not(Box::new(self.one(depth + 1)?)));
        }
        if self.take("(") {
            let s = self.or(depth + 1)?;
            return self.take(")").then_some(s);
        }
        let k = self.next()?;
        if k.starts_with(|c: char| !c.is_alphanumeric()) {
            return None;
        }
        if matches!(k.as_str(), "all" | "global" | "has") && self.take("(") {
            let s = match k.as_str() {
                "all" => Sel::All,
                "global" => Sel::Global,
                _ => Sel::Has(self.next()?),
            };
            return self.take(")").then_some(s);
        }
        let not = |s| Sel::Not(Box::new(s));
        Some(match self.next()?.as_str() {
            "==" => Sel::In(k, vec![self.text()?]),
            "!=" => not(Sel::In(k, vec![self.text()?])),
            "in" => Sel::In(k, self.set()?),
            "not" if self.take("in") => not(Sel::In(k, self.set()?)),
            "contains" => Sel::Text("contains", k, self.text()?),
            "starts" if self.take("with") => Sel::Text("starts", k, self.text()?),
            "ends" if self.take("with") => Sel::Text("ends", k, self.text()?),
            _ => return None,
        })
    }
    fn set(&mut self) -> Option<Vec<String>> {
        let mut l = vec![];
        if !self.take("{") {
            return None;
        }
        while !self.take("}") {
            l.push(self.text()?);
            self.take(",");
        }
        Some(l)
    }
}

/// Addresses under a name, from Calico's network sets.
struct NetSet {
    ns: Option<String>,
    labels: Labels,
    nets: Vec<IpNet>,
}

/// One rule of a policy, before it is written down for a pod.
struct Way {
    conds: Vec<Cond>,
    line: u32,
    id: String,
}

pub struct Part {
    pub order: f64,
    pub name: String,
    pub rules: Vec<Rule>,
    /// What no rule of the stage takes is refused.
    pub closes: bool,
    pub file: String,
}

pub struct Stage {
    pub order: f64,
    pub name: String,
    pub parts: Vec<Part>,
    /// What this stage does not decide goes on, although a policy selects the pod.
    pub open: bool,
}

/// NetworkPolicy, Calico's default tier and what Cilium allows are all judged in this one.
pub const POLICIES: f64 = 1e6;
/// Where Calico puts a NetworkPolicy among its own.
pub const PLAIN: f64 = 1000.0;

enum Kind {
    /// ClusterNetworkPolicy, AdminNetworkPolicy, BaselineAdminNetworkPolicy; the flag says baseline.
    Admin(bool),
    Cilium,
    Calico,
}

pub struct Policy<'a> {
    kind: Kind,
    doc: &'a Doc<'a>,
    spec: &'a Yaml,
    ns: Option<String>,
    name: String,
    of: Sel,
    of_ns: Sel,
}

impl Policy<'_> {
    pub fn title(&self) -> String {
        self.ns.as_ref().map_or(self.name.clone(), |n| format!("{n}/{}", self.name))
    }
    pub fn place(&self) -> (&str, u32) {
        (self.doc.file, self.spec.line)
    }
}

pub struct Cluster<'a> {
    pub policies: Vec<Policy<'a>>,
    sets: Vec<NetSet>,
    /// Calico's tiers: name, order, and whether what their policies do not decide goes on.
    tiers: Vec<(String, f64, bool)>,
}

/// The first of these keys that is written.
fn first<'a>(y: &'a Yaml, keys: &[&'static str]) -> Option<(&'static str, &'a Yaml)> {
    keys.iter().find(|k| y.has(k)).map(|k| (*k, y.get(k)))
}

fn number(y: &Yaml) -> Option<f64> {
    y.str()?.parse().ok()
}

impl<'a> Cluster<'a> {
    pub fn read(docs: &'a [Doc<'a>], notes: &mut Vec<Finding>, errors: &mut Vec<ParseError>) -> Self {
        let mut c = Self { policies: vec![], sets: vec![], tiers: vec![] };
        for d in docs {
            let api = d.y.get("apiVersion").str().unwrap_or("");
            let (ns, name) = meta(&d.y);
            let what = d.y.get("kind").str().unwrap_or("");
            let mut odd = |y: &Yaml, why: &str| {
                let m = format!("the {what} {name} is not read: {why}");
                notes.push(Finding::new("not-read", Level::Warning, m).at(d.file, y.line.max(1)));
            };
            let spec = d.y.get("spec");
            let calico = api.contains("projectcalico.org");
            match what {
                "ClusterNetworkPolicy" | "AdminNetworkPolicy" | "BaselineAdminNetworkPolicy" => {
                    let base = what.starts_with("Base") || spec.get("tier").str() == Some("Baseline");
                    let s = spec.get("subject");
                    let (of_ns, of) = pods_of(s).unwrap_or((Sel::Or(vec![]), Sel::All));
                    c.policies.push(Policy { kind: Kind::Admin(base), doc: d, spec, ns: None, name, of, of_ns });
                }
                "CiliumNetworkPolicy" | "CiliumClusterwideNetworkPolicy" => {
                    let ns = (what == "CiliumNetworkPolicy").then_some(ns);
                    let one = d.y.has("spec").then_some(spec);
                    for spec in one.into_iter().chain(d.y.get("specs").list()) {
                        if spec.has("nodeSelector") {
                            odd(spec, "it is for nodes, and only pods are part of the model");
                            continue;
                        }
                        let of = labels_of(spec.get("endpointSelector"));
                        let kind = Kind::Cilium;
                        c.policies.push(Policy { kind, doc: d, spec, ns: ns.clone(), name: name.clone(), of, of_ns: Sel::All });
                    }
                }
                "NetworkPolicy" | "GlobalNetworkPolicy" if calico => {
                    let mut sel = |k: &str| {
                        expression(spec.get(k).str().unwrap_or("")).unwrap_or_else(|m| {
                            errors.push(err(d.file, spec.get(k).line, m));
                            Sel::All
                        })
                    };
                    let (of, of_ns) = (sel("selector"), sel("namespaceSelector"));
                    if spec.get("serviceAccountSelector").str().is_some_and(|s| !s.is_empty()) {
                        odd(spec.get("serviceAccountSelector"), "it selects by service account");
                        continue;
                    }
                    if ["doNotTrack", "preDNAT"].iter().any(|k| spec.get(k).str() == Some("true")) {
                        odd(spec, "it is for nodes, and only pods are part of the model");
                        continue;
                    }
                    let ns = (what == "NetworkPolicy").then_some(ns);
                    c.policies.push(Policy { kind: Kind::Calico, doc: d, spec, ns, name, of, of_ns });
                }
                "NetworkSet" | "GlobalNetworkSet" if calico => c.sets.push(NetSet {
                    ns: (what == "NetworkSet").then_some(ns),
                    labels: crate::k8s::labels(d.y.at(&["metadata", "labels"])),
                    nets: spec.get("nets").list().iter().filter_map(|n| parse_net(n.str()?)).collect(),
                }),
                "Tier" if calico => {
                    let order = number(spec.get("order")).unwrap_or(f64::INFINITY);
                    c.tiers.push((name, order, spec.get("defaultAction").str() == Some("Pass")));
                }
                _ => {}
            }
        }
        c
    }

    /// Pods that the policies speak of, for when no workload is given: namespace and labels.
    pub fn stand_ins(&self) -> Vec<(String, Labels)> {
        let mut out = vec![];
        let ns_name = |s: &Sel| {
            let l = s.wants();
            l.into_iter().find(|l| matches!(l.0.as_str(), "kubernetes.io/metadata.name" | "projectcalico.org/name")).map(|l| l.1)
        };
        for p in &self.policies {
            let home = p.ns.clone().unwrap_or("default".into());
            let mut add = |ns: Option<String>, s: &Sel| {
                let mut l = s.wants();
                let named = l.iter().position(|l| l.0 == "io.kubernetes.pod.namespace").map(|i| l.remove(i).1);
                l.retain(|l| !l.0.starts_with("io.cilium.") && !l.0.starts_with("reserved:"));
                if let Some(ns) = named.or(ns).or((!l.is_empty()).then(|| home.clone())) {
                    out.push((ns, l));
                }
            };
            add(ns_name(&p.of_ns), &p.of);
            for (list, side, _) in crate::k8s::SIDES {
                for r in p.spec.get(list).list().iter().chain(p.spec.get(&format!("{list}Deny")).list()) {
                    match p.kind {
                        Kind::Admin(_) => r.get(side).list().iter().filter_map(pods_of).for_each(|(n, s)| add(ns_name(&n), &s)),
                        Kind::Cilium => {
                            r.get(&format!("{side}Endpoints")).list().iter().for_each(|s| add(None, &labels_of(s)));
                        }
                        Kind::Calico => {
                            for e in [r.get("source"), r.get("destination")] {
                                let s = |k: &str| e.get(k).str().and_then(|s| expression(s).ok()).unwrap_or(Sel::All);
                                add(ns_name(&s("namespaceSelector")), &s("selector"));
                            }
                        }
                    }
                }
            }
        }
        out
    }

    /// Whether a policy is for this pod.
    pub fn selects(&self, p: &Policy, pod: &Pod) -> bool {
        p.ns.as_ref().is_none_or(|n| *n == pod.ns) && p.of_ns.fits(&pod.space) && p.of.fits(&pod.all)
    }

    /// Everything these policies say about one direction of a pod, unsorted.
    pub fn stages(&self, pod: &Pod, pods: &[Pod], dir: &str, errors: &mut Vec<ParseError>) -> Vec<Stage> {
        let mut out: Vec<Stage> = vec![];
        let ingress = dir == "Ingress";
        let list = if ingress { "ingress" } else { "egress" };
        let mut put = |order: f64, name: &str, open: bool, part: Part| match out.iter_mut().find(|s| s.name == name) {
            Some(s) => s.parts.push(part),
            None => out.push(Stage { order, name: name.into(), open, parts: vec![part] }),
        };
        for p in self.policies.iter().filter(|p| self.selects(p, pod)) {
            let w = Writer { p, pod, pods, ingress, sets: &self.sets };
            let (title, rules) = (p.title(), p.spec.get(list).list());
            let part = |order: f64, rules: Vec<Rule>, closes: bool| Part {
                order,
                name: title.clone(),
                rules,
                closes,
                file: p.doc.file.into(),
            };
            match p.kind {
                Kind::Admin(base) => {
                    let mut l = vec![];
                    for (k, r) in rules.iter().enumerate() {
                        let action = match r.get("action").str().unwrap_or("") {
                            "Accept" | "Allow" => Action::Accept,
                            "Deny" => Action::Drop,
                            "Pass" => Action::Return,
                            a => {
                                errors.push(err(p.doc.file, r.line, format!("`{a}` is not Accept, Deny or Pass")));
                                continue;
                            }
                        };
                        let id = format!("{title} {list}[{k}]");
                        w.write(&mut l, w.admin_peers(r, &id, &action), w.admin_ports(r), action);
                    }
                    let (at, name) = if base { (1e7, "baseline policies") } else { (1e3, "admin policies") };
                    put(at, name, true, part(number(p.spec.get("priority")).unwrap_or(0.0), l, false));
                }
                Kind::Cilium => {
                    let deny = p.spec.get(&format!("{list}Deny")).list();
                    let mut l = vec![];
                    for (k, r) in deny.iter().enumerate() {
                        w.write(&mut l, w.cilium_peers(r, &format!("{title} {list}Deny[{k}]")), w.cilium_ports(r), Action::Drop);
                    }
                    if !l.is_empty() {
                        put(POLICIES - 1.0, "denies", true, part(0.0, l, false));
                    }
                    let mut l = vec![];
                    for (k, r) in rules.iter().enumerate() {
                        w.write(&mut l, w.cilium_peers(r, &format!("{title} {list}[{k}]")), w.cilium_ports(r), Action::Accept);
                    }
                    let closes = match p.spec.at(&["enableDefaultDeny", list]).str() {
                        Some(s) => s == "true",
                        None => !(rules.is_empty() && deny.is_empty()),
                    };
                    if closes || !l.is_empty() {
                        put(POLICIES, "policies", false, part(PLAIN, l, closes));
                    }
                }
                Kind::Calico => {
                    let types = p.spec.get("types").list();
                    let applies = if types.is_empty() {
                        p.spec.has(list) && !rules.is_empty() || ingress && p.spec.get("egress").list().is_empty()
                    } else {
                        types.iter().any(|t| t.str() == Some(dir))
                    };
                    if !applies {
                        continue;
                    }
                    let mut l = vec![];
                    for (k, r) in rules.iter().enumerate() {
                        let action = match r.get("action").str().unwrap_or("").to_lowercase().as_str() {
                            "allow" => Action::Accept,
                            "deny" => Action::Drop,
                            "pass" => Action::Return,
                            "log" => continue,
                            a => {
                                errors.push(err(p.doc.file, r.line, format!("`{a}` is not Allow, Deny, Log or Pass")));
                                continue;
                            }
                        };
                        let id = format!("{title} {list}[{k}]");
                        match w.calico(r) {
                            Ok(conds) => w.write(&mut l, vec![Way { conds, line: r.line, id }], vec![], action),
                            Err(m) => errors.push(err(p.doc.file, r.line, m)),
                        }
                    }
                    let part = part(number(p.spec.get("order")).unwrap_or(f64::INFINITY), l, true);
                    match p.spec.get("tier").str().unwrap_or("default") {
                        "default" => put(POLICIES, "policies", false, part),
                        t => {
                            let (at, open) = self.tiers.iter().find(|x| x.0 == t).map_or((f64::INFINITY, false), |x| (x.1, x.2));
                            put(at, &format!("tier {t}"), open, part);
                        }
                    }
                }
            }
        }
        out
    }
}

/// `namespaces` or `pods` of a ClusterNetworkPolicy: which namespaces, and which pods in them.
fn pods_of(y: &Yaml) -> Option<(Sel, Sel)> {
    if y.has("namespaces") {
        return Some((labels_of(y.get("namespaces")), Sel::All));
    }
    let p = y.get("pods");
    y.has("pods").then(|| (labels_of(p.get("namespaceSelector")), labels_of(p.get("podSelector"))))
}

struct Writer<'a> {
    p: &'a Policy<'a>,
    pod: &'a Pod,
    pods: &'a [Pod],
    ingress: bool,
    sets: &'a [NetSet],
}

fn unknown(s: impl Into<String>) -> Cond {
    Cond::Unknown(s.into())
}

impl Writer<'_> {
    /// The other end of the connection.
    fn far(&self, l: Vec<IpNet>, neg: bool) -> Cond {
        if self.ingress { Cond::Src(l, neg) } else { Cond::Dst(l, neg) }
    }

    fn pick(&self, f: impl Fn(&Pod) -> bool) -> Vec<IpNet> {
        self.pods.iter().filter(|x| f(x)).map(|x| x.ip.into()).collect()
    }

    /// The numbers of a named port: of this pod for ingress, of any pod for egress.
    fn named(&self, name: &str) -> Vec<(u16, u16)> {
        let of: &[Pod] = if self.ingress { std::slice::from_ref(self.pod) } else { self.pods };
        of.iter().flat_map(|p| &p.ports).filter(|x| x.0 == name).map(|x| (x.1, x.1)).collect()
    }

    fn write(&self, out: &mut Vec<Rule>, ways: Vec<Way>, ports: Vec<(Vec<Cond>, String)>, action: Action) {
        let ports = if ports.is_empty() { vec![(vec![], String::new())] } else { ports };
        for w in &ways {
            for (c, text) in &ports {
                out.push(Rule {
                    id: w.id.clone(),
                    line: w.line,
                    text: format!("{} {text}", w.id).trim().into(),
                    conds: w.conds.iter().chain(c).cloned().collect(),
                    action: action.clone(),
                });
            }
        }
    }

    fn admin_peers(&self, r: &Yaml, id: &str, action: &Action) -> Vec<Way> {
        let side = if self.ingress { "from" } else { "to" };
        let peers = r.get(side).list().iter().enumerate();
        peers
            .map(|(j, q)| {
                let conds = if let Some((n, s)) = pods_of(q) {
                    vec![self.far(self.pick(|x| n.fits(&x.space) && s.fits(&x.labels)), false)]
                } else if q.has("networks") {
                    vec![self.far(q.get("networks").list().iter().filter_map(|x| parse_net(x.str()?)).collect(), false)]
                } else if let Some((k, _)) = first(q, &["nodes", "domainNames"]) {
                    vec![self.outside(), unknown(k)]
                } else if *action == Action::Accept {
                    // A peer of a newer version: to be safe, it allows nothing and denies everything.
                    vec![self.far(vec![], false)]
                } else {
                    vec![]
                };
                Way { conds, line: q.line, id: format!("{id}.{side}[{j}]") }
            })
            .collect()
    }

    fn admin_ports(&self, r: &Yaml) -> Vec<(Vec<Cond>, String)> {
        let mut out = vec![];
        let mut add = |proto: &str, a: &Yaml, b: &Yaml| {
            let mut c = vec![Cond::Proto(vec![proto_number(&proto.to_lowercase()).unwrap_or(TCP)], false)];
            let mut text = proto.to_lowercase();
            if let Some(lo) = a.str().and_then(|s| s.parse().ok()) {
                let hi = b.str().and_then(|s| s.parse().ok()).unwrap_or(lo);
                c.push(Cond::Dport(vec![(lo, hi)], false));
                text += &format!("/{}", ports_text((lo, hi)));
            }
            out.push((c, text));
        };
        for q in r.get("protocols").list() {
            for proto in ["tcp", "udp", "sctp"].iter().filter(|k| q.has(k)) {
                let d = q.at(&[proto, "destinationPort"]);
                match d.has("range") {
                    true => add(proto, d.at(&["range", "start"]), d.at(&["range", "end"])),
                    false => add(proto, d.get("number"), d.get("number")),
                }
            }
        }
        for q in r.get("ports").list() {
            if let Some((k, p)) = first(q, &["portNumber", "portRange"]) {
                let (a, b) = if k == "portNumber" { ("port", "port") } else { ("start", "end") };
                add(p.get("protocol").str().unwrap_or("TCP"), p.get(a), p.get(b));
            }
        }
        for q in r.get("protocols").list().iter().chain(r.get("ports").list()) {
            if let Some(n) = q.get("destinationNamedPort").str().or(q.get("namedPort").str()) {
                out.push((vec![Cond::Proto(vec![TCP, UDP, 132], false), Cond::Dport(self.named(n), false)], n.into()));
            }
        }
        out
    }

    /// Everything that is not a pod.
    fn outside(&self) -> Cond {
        self.far(self.pick(|_| true), true)
    }

    fn cilium_peers(&self, r: &Yaml, id: &str) -> Vec<Way> {
        let side = if self.ingress { "from" } else { "to" };
        let mut out = vec![];
        let mut any = false;
        for (what, l) in r.map().iter().filter_map(|(k, v)| Some((k.strip_prefix(side)?, v))) {
            if what == "Ports" {
                continue;
            }
            any = true;
            for (j, q) in l.list().iter().enumerate() {
                let conds = match what {
                    "Endpoints" => {
                        let s = labels_of(q);
                        if s.names(&|k| k.starts_with("reserved:")) {
                            vec![self.outside(), unknown("reserved labels")]
                        } else {
                            // Without a word about namespaces, a policy in a namespace means its own.
                            let spaces =
                                |k: &str| k == "io.kubernetes.pod.namespace" || k.starts_with("io.cilium.k8s.namespace.labels.");
                            let own = self.p.ns.as_ref().filter(|_| !s.names(&spaces));
                            vec![self.far(self.pick(|x| own.is_none_or(|n| *n == x.ns) && s.fits(&x.all)), false)]
                        }
                    }
                    // Addresses never mean pods here, even if they are the same.
                    "CIDR" | "CIDRSet" => {
                        let net = q.str().or(q.get("cidr").str()).and_then(parse_net);
                        let except: Vec<IpNet> = q.get("except").list().iter().filter_map(|x| parse_net(x.str()?)).collect();
                        let mut c = vec![self.outside()];
                        match net {
                            Some(n) => c.push(self.far(vec![n], false)),
                            None => c.push(unknown("a CIDR group")),
                        }
                        if !except.is_empty() {
                            c.push(self.far(except, true));
                        }
                        c
                    }
                    "Entities" => match q.str().unwrap_or("") {
                        "all" => vec![],
                        "cluster" | "cluster-mesh" => {
                            let mut l = self.pick(|_| true);
                            l.push(self.gateway());
                            vec![self.far(l, false)]
                        }
                        "world" => vec![self.outside(), self.far(vec![self.gateway()], true)],
                        "world-ipv4" => vec![self.outside(), self.far(parse_net("0.0.0.0/0").into_iter().collect(), false)],
                        "world-ipv6" => vec![self.outside(), self.far(parse_net("::/0").into_iter().collect(), false)],
                        "host" => vec![self.far(vec![self.gateway()], false)],
                        "none" => vec![self.far(vec![], false)],
                        e => vec![self.outside(), unknown(e)],
                    },
                    "FQDNs" => {
                        let name = q.get("matchName").str().or(q.get("matchPattern").str()).unwrap_or("a DNS name");
                        vec![self.outside(), unknown(name)]
                    }
                    "Nodes" => vec![self.outside(), unknown("nodes")],
                    w => vec![unknown(format!("{side}{w}"))],
                };
                out.push(Way { conds, line: q.line, id: format!("{id}.{side}{what}[{j}]") });
            }
        }
        // Ports alone mean everybody; a rule that says nothing allows nothing.
        if !any && (r.has("toPorts") || r.has("icmps")) {
            out.push(Way { conds: vec![], line: r.line, id: id.into() });
        }
        out
    }

    fn gateway(&self) -> IpNet {
        IpNet::from(std::net::IpAddr::from(crate::k8s::GATEWAY))
    }

    fn cilium_ports(&self, r: &Yaml) -> Vec<(Vec<Cond>, String)> {
        let mut out = vec![];
        for q in r.get("toPorts").list() {
            // What a proxy asks inside the connection. All DNS names is the usual way to only watch them.
            let mut asks: Vec<Cond> = vec![];
            for (k, l) in q.get("rules").map() {
                let all = k == "dns" && l.list().iter().any(|x| x.get("matchPattern").str() == Some("*"));
                if !l.list().is_empty() && !all {
                    asks.push(unknown(format!("{k} rules")));
                }
            }
            if let Some((k, _)) = first(q, &["serverNames", "listener"]) {
                asks.push(unknown(k));
            }
            if q.get("ports").list().is_empty() {
                out.push((asks.clone(), String::new()));
            }
            for x in q.get("ports").list() {
                let proto = x.get("protocol").str().unwrap_or("ANY").to_lowercase();
                let mut c = vec![match proto.as_str() {
                    "any" | "" => Cond::Proto(vec![TCP, UDP, 132], false),
                    "ipip" => Cond::Proto(vec![4], false),
                    "ipv6" => Cond::Proto(vec![41], false),
                    "vrrp" => Cond::Proto(vec![112], false),
                    "igmp" => Cond::Proto(vec![2], false),
                    p => Cond::Proto(proto_number(p).into_iter().collect(), false),
                }];
                let port = x.get("port").str().unwrap_or("0");
                match port.parse::<u16>() {
                    Ok(0) => {}
                    Ok(a) => {
                        let b = x.get("endPort").str().and_then(|s| s.parse().ok()).filter(|b| *b >= a).unwrap_or(a);
                        c.push(Cond::Dport(vec![(a, b)], false));
                    }
                    Err(_) => c.push(Cond::Dport(self.named(port), false)),
                }
                c.extend(asks.iter().cloned());
                out.push((c, format!("{proto}/{port}")));
            }
        }
        for f in r.get("icmps").list().iter().flat_map(|x| x.get("fields").list()) {
            let proto = if f.get("family").str() == Some("IPv6") { ICMP6 } else { ICMP };
            let ty = f.get("type").str().unwrap_or("");
            out.push((vec![Cond::Proto(vec![proto], false), unknown(format!("icmp type {ty}"))], format!("icmp type {ty}")));
        }
        out
    }

    fn calico(&self, r: &Yaml) -> Result<Vec<Cond>, String> {
        let mut c = vec![];
        for (k, neg) in [("protocol", false), ("notProtocol", true)] {
            if let Some(s) = r.get(k).str() {
                let n = if s.eq_ignore_ascii_case("udplite") { Some(136) } else { proto_number(&s.to_lowercase()) };
                c.push(Cond::Proto(vec![n.ok_or(format!("`{s}` is not a protocol"))?], neg));
            }
        }
        if let Some(v) = r.get("ipVersion").str() {
            c.push(Cond::Src(parse_net(if v == "6" { "::/0" } else { "0.0.0.0/0" }).into_iter().collect(), false));
        }
        if let Some((k, _)) = first(r, &["icmp", "notICMP", "http"]) {
            c.push(unknown(k));
        }
        for (key, src) in [("source", true), ("destination", false)] {
            let e = r.get(key);
            let make = |l: Vec<IpNet>, neg: bool| if src { Cond::Src(l, neg) } else { Cond::Dst(l, neg) };
            let sel = |k: &str| e.get(k).str().filter(|s| !s.is_empty()).map(expression).transpose();
            let (yes, no, ns) = (sel("selector")?, sel("notSelector")?, sel("namespaceSelector")?);
            // Pods and network sets, from the namespaces that are meant.
            let pick = |s: &Sel, ns: Option<&Sel>, own: Option<&String>| -> Vec<IpNet> {
                let inside = |name: Option<&String>, space: Option<&Labels>| match (ns, own) {
                    (Some(Sel::Global), _) => name.is_none(),
                    (Some(n), _) => space.is_some_and(|l| n.fits(l)),
                    (None, Some(o)) => name == Some(o),
                    (None, None) => true,
                };
                let mut l = self.pick(|x| inside(Some(&x.ns), Some(&x.space)) && s.fits(&x.all));
                for t in self.sets.iter().filter(|t| s.fits(&t.labels)) {
                    let space = t.ns.as_ref().and_then(|n| self.pods.iter().find(|p| p.ns == *n)).map(|p| &p.space);
                    if inside(t.ns.as_ref(), space) {
                        l.extend(&t.nets);
                    }
                }
                l
            };
            let own = self.p.ns.as_ref().filter(|_| yes.is_some() || no.is_some());
            if yes.is_some() || ns.is_some() || own.is_some() {
                c.push(make(pick(yes.as_ref().unwrap_or(&Sel::All), ns.as_ref(), own), false));
            }
            if let Some(n) = &no {
                c.push(make(pick(n, None, None), true));
            }
            for (k, neg) in [("nets", false), ("notNets", true)] {
                if e.has(k) && !e.get(k).list().is_empty() {
                    let l: Option<Vec<IpNet>> = e.get(k).list().iter().map(|x| parse_net(x.str()?)).collect();
                    c.push(make(l.ok_or(format!("{key}.{k} has something that is not a network"))?, neg));
                }
            }
            for (k, neg) in [("ports", false), ("notPorts", true)] {
                if e.has(k) && !e.get(k).list().is_empty() {
                    let l = e.get(k).list().iter().filter_map(|x| x.str());
                    let l = l.flat_map(|s| parse_ports(s).map_or_else(|| self.named(s), |p| vec![p])).collect();
                    c.push(if src { Cond::Sport(l, neg) } else { Cond::Dport(l, neg) });
                }
            }
            if let Some((k, _)) = first(e, &["serviceAccounts", "services"]) {
                c.push(unknown(k));
            }
        }
        Ok(c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selectors() {
        let l: Labels = vec![("app".into(), "web-1".into()), ("tier/x".into(), "a".into())];
        for (s, want) in [
            ("", true),
            ("all()", true),
            ("global()", false),
            ("app == 'web-1'", true),
            ("app != \"web-1\"", false),
            ("other != 'x'", true),
            ("has(tier/x) && !has(other)", true),
            ("app in { 'db', 'web-1' }", true),
            ("app not in {'db'} && (other == 'x' || tier/x == 'a')", true),
            ("app starts with 'web' && app ends with '2'", false),
            ("app contains 'b-'", true),
            ("!(app == 'web-1')", false),
        ] {
            assert_eq!(expression(s).unwrap().fits(&l), want, "{s}");
        }
        for s in ["app =", "app == web", "(app == 'x'", "has(app", "app == 'x", "app == 'x' 'y'", "&& a == 'b'"] {
            assert!(expression(s).is_err(), "{s}");
        }
        assert!(expression(&"!".repeat(100_000)).is_err() && expression(&"(".repeat(100_000)).is_err());
    }
}
