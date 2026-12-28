//! Kubernetes manifests: workloads, services and NetworkPolicies.
//!
//! Every workload becomes one host with one address; its replicas would behave alike. A made-up router stands for the
//! cluster network, and services of type LoadBalancer or NodePort are published on it to the outside.

use crate::cluster::{Cluster, PLAIN, POLICIES, Part, Stage, labels_of};
use crate::yaml::{self, Kind as Y, Node as Yaml};
use crate::{ParseError, err};
use net_core::*;
use std::net::{IpAddr, Ipv4Addr};

pub type Labels = Vec<(String, String)>;

pub struct Pod {
    pub ns: String,
    name: String,
    pub labels: Labels,
    pub ports: Vec<(String, u16)>,
    pub ip: IpAddr,
    /// The labels of its namespace.
    pub space: Labels,
    /// Its own labels, and those that Cilium and Calico add for the namespace.
    pub all: Labels,
}

pub struct Doc<'a> {
    pub file: &'a str,
    pub y: Yaml,
}

pub fn labels(y: &Yaml) -> Labels {
    y.map().iter().map(|(k, v)| (k.clone(), v.str().unwrap_or("").to_string())).collect()
}

pub fn label<'a>(l: &'a Labels, k: &str) -> Option<&'a str> {
    l.iter().find(|l| l.0 == k).map(|l| l.1.as_str())
}

/// Does a label selector match? An empty one matches everything.
fn selects(sel: &Yaml, l: &Labels) -> bool {
    labels_of(sel).fits(l)
}

pub fn meta(y: &Yaml) -> (String, String) {
    let m = y.get("metadata");
    (m.get("namespace").str().unwrap_or("default").to_string(), m.get("name").str().unwrap_or("unnamed").to_string())
}

/// The list of rules in a policy, the key of their peers, and the policy type.
pub const SIDES: [(&str, &str, &str); 2] = [("ingress", "from", "Ingress"), ("egress", "to", "Egress")];
/// The address of the cluster in the network of the pods.
pub const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 244, 0, 1);

pub fn parse(net: &mut Network, files: &[(&str, &str)]) -> Result<(), Vec<ParseError>> {
    let mut docs: Vec<Doc> = vec![];
    let mut errors = vec![];
    for (file, text) in files {
        match yaml::read(text) {
            Ok(l) => {
                for y in l {
                    // A `List` holds other objects.
                    if y.get("kind").str().is_some_and(|k| k.ends_with("List")) {
                        docs.extend(y.get("items").list().iter().map(|y| Doc { file, y: y.clone() }));
                    } else if y.kind != Y::Null {
                        docs.push(Doc { file, y });
                    }
                }
            }
            Err((line, m)) => errors.push(err(file, line, m)),
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    let kind = |d: &Doc| d.y.get("kind").str().unwrap_or("").to_string();
    let mut spaces: Vec<(String, Labels)> = vec![];
    for d in docs.iter().filter(|d| kind(d) == "Namespace") {
        spaces.push((meta(&d.y).1, labels(d.y.at(&["metadata", "labels"]))));
    }
    let mut pods: Vec<Pod> = vec![];
    let mut fresh = 0u32;
    let mut new_ip = || {
        fresh += 1;
        IpAddr::V4(Ipv4Addr::from(0x0af4_0000 + 256 + fresh))
    };
    for d in &docs {
        let spec = match kind(d).as_str() {
            "Pod" => &d.y,
            "Deployment" | "StatefulSet" | "DaemonSet" | "ReplicaSet" | "Job" | "ReplicationController" => {
                d.y.at(&["spec", "template"])
            }
            "CronJob" => d.y.at(&["spec", "jobTemplate", "spec", "template"]),
            _ => continue,
        };
        let (ns, name) = meta(&d.y);
        let ports =
            spec.at(&["spec", "containers"]).list().iter().flat_map(|c| c.get("ports").list()).filter_map(|p| {
                Some((p.get("name").str().unwrap_or("").to_string(), p.get("containerPort").str()?.parse().ok()?))
            });
        let ip = d.y.at(&["status", "podIP"]).str().and_then(|s| s.parse().ok()).unwrap_or_else(&mut new_ip);
        pods.push(Pod {
            ns,
            name,
            labels: labels(spec.at(&["metadata", "labels"])),
            ports: ports.collect(),
            ip,
            space: vec![],
            all: vec![],
        });
    }
    let policies: Vec<&Doc> = docs
        .iter()
        .filter(|d| kind(d) == "NetworkPolicy" && !d.y.get("apiVersion").str().unwrap_or("").contains("projectcalico"))
        .collect();
    let more = Cluster::read(&docs, &mut net.notes, &mut errors);
    if pods.is_empty() {
        // Policies alone: put a stand-in where each selector points, so that there is something to ask about.
        let mut put = |ns: &str, l: Labels| {
            let there = |p: &Pod| p.ns == ns && l.iter().all(|(k, v)| label(&p.labels, k) == Some(v));
            if !pods.iter().any(there) {
                let mut name = l.first().map_or("pod", |l| &l.1).to_string();
                while pods.iter().any(|p| p.ns == ns && p.name == name) {
                    name.push('_');
                }
                let ip = new_ip();
                pods.push(Pod { ns: ns.into(), name, labels: l, ports: vec![], ip, space: vec![], all: vec![] });
            }
        };
        let mut add = |ns: &str, sel: &Yaml| {
            let l = labels(sel.get("matchLabels"));
            if !l.is_empty() {
                put(ns, l);
            }
        };
        for d in &policies {
            let (ns, _) = meta(&d.y);
            let spec = d.y.get("spec");
            add(&ns, spec.get("podSelector"));
            for (list, side, _) in SIDES {
                for p in spec.get(list).list().iter().flat_map(|r| r.get(side).list()) {
                    let other = p.at(&["namespaceSelector", "matchLabels", "kubernetes.io/metadata.name"]).str();
                    if p.has("podSelector") && (other.is_some() || !p.has("namespaceSelector")) {
                        add(other.unwrap_or(&ns), p.get("podSelector"));
                    }
                }
            }
        }
        // The ones with labels first: they also stand for "some pod" of their namespace.
        let mut l = more.stand_ins();
        l.sort_by_key(|x| x.1.is_empty());
        for (ns, l) in l {
            put(&ns, l);
        }
    }
    for p in &pods {
        if !spaces.iter().any(|s| s.0 == p.ns) {
            spaces.push((p.ns.clone(), vec![]));
        }
    }
    for (n, l) in &mut spaces {
        l.push(("kubernetes.io/metadata.name".into(), n.clone()));
    }
    for p in &mut pods {
        p.space = spaces.iter().find(|s| s.0 == p.ns).map(|s| s.1.clone()).unwrap_or_default();
        p.space.push(("projectcalico.org/name".into(), p.ns.clone()));
        p.all = p.labels.clone();
        for k in ["io.kubernetes.pod.namespace", "projectcalico.org/namespace"] {
            p.all.push((k.into(), p.ns.clone()));
        }
        p.all.push(("projectcalico.org/orchestrator".into(), "k8s".into()));
        for (k, v) in &p.space {
            p.all.push((format!("io.cilium.k8s.namespace.labels.{k}"), v.clone()));
            p.all.push((format!("pcns.{k}"), v.clone()));
        }
    }

    let addr = |ip: IpAddr, len: u8| IpNet::new(ip, len).map_err(|_| vec![err("", 0, "bad address")]);
    let gw = GATEWAY;
    let mut cluster = Node::new("cluster", Kind::Router);
    cluster.synthetic = true;
    // The outside only gets in through published services.
    let mut wan = vec![addr(Ipv4Addr::new(203, 0, 113, 2).into(), 24)?];
    let mut dnat = Chain {
        name: "services".into(),
        scope: "cluster".into(),
        rules: vec![],
        policy: Some(Action::Accept),
        stateful: false,
        additive: false,
        v6: None,
        file: String::new(),
        line: 0,
    };
    let first_node = net.nodes.len();
    for p in &pods {
        let mut n = Node::new(format!("{}/{}", p.ns, p.name), Kind::Host);
        n.ifaces.push(Iface::new("eth0", vec![addr(p.ip, if p.ip.is_ipv4() { 16 } else { 64 })?]));
        n.ifaces[0].seg = Some("pods".into());
        n.routes.push(Route {
            dst: "0.0.0.0/0".parse().expect("constant"),
            via: Via::Ip(gw.into()),
            distance: 1,
            vrf: String::new(),
            file: String::new(),
            line: 0,
        });
        net.nodes.push(n);
    }
    for d in docs.iter().filter(|d| kind(d) == "Service") {
        let (ns, name) = meta(&d.y);
        let spec = d.y.get("spec");
        let line = d.y.get("metadata").line;
        let sel = labels(spec.get("selector"));
        if sel.is_empty() {
            continue;
        }
        let hit: Vec<&Pod> = pods.iter().filter(|p| p.ns == ns && sel.iter().all(|l| p.labels.contains(l))).collect();
        if hit.is_empty() {
            net.notes.push(
                Finding::new("no-pods", Level::Warning, format!("the service {ns}/{name} selects no pod"))
                    .at(d.file, line)
                    .fix("correct the selector, or include the manifest of its workload"),
            );
            continue;
        }
        let ty = spec.get("type").str().unwrap_or("ClusterIP");
        if !matches!(ty, "LoadBalancer" | "NodePort") {
            continue;
        }
        let vip = if ty == "LoadBalancer" {
            let ip =
                d.y.at(&["status", "loadBalancer", "ingress"])
                    .list()
                    .first()
                    .and_then(|i| i.get("ip").str())
                    .and_then(|s| s.parse().ok());
            let ip = ip.unwrap_or_else(|| IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9 + wan.len() as u8)));
            wan.push(addr(ip, if ip.is_ipv4() { 32 } else { 128 })?);
            ip
        } else {
            wan[0].addr()
        };
        for p in spec.get("ports").list() {
            let Some(port) = p.get("port").str().and_then(|x| x.parse::<u16>().ok()) else { continue };
            let outer = if ty == "LoadBalancer" { Some(port) } else { p.get("nodePort").str().and_then(|x| x.parse().ok()) };
            let Some(outer) = outer else { continue };
            let proto = p.get("protocol").str().map_or(TCP, |s| proto_number(&s.to_lowercase()).unwrap_or(TCP));
            let target = p.get("targetPort").str().unwrap_or("");
            // A named target may be another number in each pod.
            let mut by: Vec<(u16, Vec<IpNet>)> = vec![];
            for q in &hit {
                let t = match target {
                    "" => Some(port),
                    t => t.parse().ok().or_else(|| q.ports.iter().find(|x| x.0 == t).map(|x| x.1)),
                };
                if let Some(t) = t {
                    match by.iter_mut().find(|b| b.0 == t) {
                        Some(b) => b.1.push(q.ip.into()),
                        None => by.push((t, vec![q.ip.into()])),
                    }
                }
            }
            for (t, ips) in by {
                dnat.rules.push(Rule {
                    id: format!("service {ns}/{name}"),
                    line: p.line,
                    text: format!("{ns}/{name} {outer}->{t}"),
                    conds: vec![
                        Cond::Dst(vec![vip.into()], false),
                        Cond::Proto(vec![proto], false),
                        Cond::Dport(vec![(outer, outer)], false),
                    ],
                    action: Action::Dnat(ips, Some((t, t))),
                });
                dnat.file = d.file.into();
            }
        }
    }

    for (i, p) in pods.iter().enumerate() {
        for (list, side, dir) in SIDES {
            let mut stages = more.stages(p, &pods, dir, &mut errors);
            for d in &policies {
                let (ns, name) = meta(&d.y);
                let spec = d.y.get("spec");
                if ns != p.ns || !selects(spec.get("podSelector"), &p.labels) {
                    continue;
                }
                let types = spec.get("policyTypes").list();
                let applies = if types.is_empty() {
                    dir == "Ingress" || spec.has("egress")
                } else {
                    types.iter().any(|t| t.str() == Some(dir))
                };
                if !applies {
                    continue;
                }
                let mut rules = vec![];
                for (k, r) in spec.get(list).list().iter().enumerate() {
                    let mut ports: Vec<(Vec<Cond>, String)> = vec![];
                    for q in r.get("ports").list() {
                        let proto = q.get("protocol").str().unwrap_or("TCP").to_lowercase();
                        let mut l = vec![Cond::Proto(vec![proto_number(&proto).unwrap_or(TCP)], false)];
                        let mut text = proto;
                        if let Some(port) = q.get("port").str() {
                            let n: Vec<(u16, u16)> = match port.parse::<u16>() {
                                Ok(a) => vec![(a, q.get("endPort").str().and_then(|e| e.parse().ok()).unwrap_or(a))],
                                // Named ports: of this pod for ingress, of any pod for egress.
                                Err(_) if dir == "Ingress" => {
                                    p.ports.iter().filter(|x| x.0 == port).map(|x| (x.1, x.1)).collect()
                                }
                                Err(_) => {
                                    pods.iter().flat_map(|p| &p.ports).filter(|x| x.0 == port).map(|x| (x.1, x.1)).collect()
                                }
                            };
                            text += &format!("/{port}");
                            l.push(Cond::Dport(n, false));
                        }
                        ports.push((l, text));
                    }
                    if ports.is_empty() {
                        ports.push((vec![], String::new()));
                    }
                    let make = |l: Vec<IpNet>, neg: bool| if dir == "Ingress" { Cond::Src(l, neg) } else { Cond::Dst(l, neg) };
                    let mut peers: Vec<(Vec<Cond>, u32, String)> = vec![];
                    for (j, q) in r.get(side).list().iter().enumerate() {
                        let id = format!("{ns}/{name} {list}[{k}].{side}[{j}]");
                        if q.has("ipBlock") {
                            let b = q.get("ipBlock");
                            let Some(cidr) = b.get("cidr").str().and_then(parse_net) else {
                                errors.push(err(d.file, b.line, "ipBlock needs a cidr"));
                                continue;
                            };
                            let mut l = vec![make(vec![cidr], false)];
                            let except: Vec<IpNet> = b.get("except").list().iter().filter_map(|x| parse_net(x.str()?)).collect();
                            if !except.is_empty() {
                                l.push(make(except, true));
                            }
                            peers.push((l, q.line, id));
                            continue;
                        }
                        let from: Vec<IpNet> = pods
                            .iter()
                            .filter(|x| {
                                if q.has("namespaceSelector") {
                                    selects(q.get("namespaceSelector"), &x.space)
                                } else {
                                    x.ns == ns
                                }
                            })
                            .filter(|x| selects(q.get("podSelector"), &x.labels))
                            .map(|x| x.ip.into())
                            .collect();
                        if from.is_empty()
                            && i == pods
                                .iter()
                                .position(|x| x.ns == ns && selects(spec.get("podSelector"), &x.labels))
                                .unwrap_or(0)
                        {
                            net.notes.push(
                                Finding::new("no-pods", Level::Warning, format!("{id} selects no pod, so it allows nothing"))
                                    .at(d.file, q.line)
                                    .fix("correct the labels, or include the manifest of that workload"),
                            );
                        }
                        peers.push((vec![make(from, false)], q.line, id));
                    }
                    if r.get(side).list().is_empty() {
                        peers.push((vec![], r.line, format!("{ns}/{name} {list}[{k}]")));
                    }
                    for (a, line, id) in &peers {
                        for (b, text) in &ports {
                            rules.push(Rule {
                                id: id.clone(),
                                line: *line,
                                text: format!("{id} {text}").trim().into(),
                                conds: a.iter().chain(b).cloned().collect(),
                                action: Action::Accept,
                            });
                        }
                    }
                }
                let part = Part { order: PLAIN, name: String::new(), rules, closes: true, file: d.file.into() };
                match stages.iter_mut().find(|s| s.order == POLICIES) {
                    Some(s) => s.parts.push(part),
                    None => {
                        stages.push(Stage { order: POLICIES, name: "policies".into(), open: false, parts: vec![part] });
                    }
                }
            }
            if stages.is_empty() {
                continue;
            }
            let scope = format!("{}/{}", p.ns, p.name);
            let id = if stages.len() == 1 && stages[0].order == POLICIES {
                net.chains.push(chain(stages.remove(0), list, &scope));
                net.chains.len() - 1
            } else {
                // One chain asks the stages in turn. What none of them decides is allowed.
                stages.sort_by(|a, b| a.order.total_cmp(&b.order).then(a.name.cmp(&b.name)));
                let mut main = Stage { order: 0.0, name: "policy".into(), open: true, parts: vec![] };
                let mut rules = vec![];
                for s in stages {
                    let c = chain(s, list, &scope);
                    rules.push(Rule {
                        id: format!("{scope} {}", c.name),
                        line: 0,
                        text: c.name.clone(),
                        conds: vec![],
                        action: Action::Jump(c.name.clone()),
                    });
                    net.chains.push(c);
                }
                main.parts.push(Part { order: 0.0, name: String::new(), rules, closes: false, file: String::new() });
                let mut c = chain(main, list, &scope);
                c.policy = Some(Action::Accept);
                net.chains.push(c);
                net.chains.len() - 1
            };
            let f = &mut net.nodes[first_node + i].ifaces[0];
            if dir == "Ingress" { &mut f.acl_in } else { &mut f.acl_out }.push(id);
        }
    }
    for q in &more.policies {
        if !pods.iter().any(|p| more.selects(q, p)) {
            let (file, line) = q.place();
            let m = format!("the policy {} selects no pod, so it protects nothing", q.title());
            net.notes.push(Finding::new("no-pods", Level::Warning, m).at(file, line).fix("correct the labels or the namespace"));
        }
    }
    for d in &policies {
        let (ns, name) = meta(&d.y);
        if !pods.iter().any(|p| p.ns == ns && selects(d.y.at(&["spec", "podSelector"]), &p.labels)) {
            net.notes.push(
                Finding::new("no-pods", Level::Warning, format!("the policy {ns}/{name} selects no pod, so it protects nothing"))
                    .at(d.file, d.y.at(&["spec", "podSelector"]).line)
                    .fix("correct the labels or the namespace"),
            );
        }
    }
    let mut pods_if = Iface::new("pods", vec![addr(gw.into(), 16)?]);
    pods_if.seg = Some("pods".into());
    let mut wan_if = Iface::new("wan", wan);
    wan_if.seg = Some("internet".into());
    cluster.ifaces = vec![pods_if, wan_if];
    cluster.routes.push(Route {
        dst: "0.0.0.0/0".parse().expect("constant"),
        via: Via::Ip(Ipv4Addr::new(203, 0, 113, 1).into()),
        distance: 1,
        vrf: String::new(),
        file: String::new(),
        line: 0,
    });
    if !dnat.rules.is_empty() {
        net.chains.push(dnat);
        cluster.hooks.prerouting.push(net.chains.len() - 1);
    }
    net.chains.push(Chain {
        name: "masquerade".into(),
        scope: "cluster".into(),
        rules: vec![Rule {
            id: "cluster/masquerade".into(),
            line: 0,
            text: "pods leave with the address of the cluster".into(),
            conds: vec![Cond::Oif(vec!["wan".into()], false), Cond::Src(vec!["10.244.0.0/16".parse().expect("constant")], false)],
            action: Action::Masquerade,
        }],
        policy: Some(Action::Accept),
        stateful: false,
        additive: true,
        v6: None,
        file: String::new(),
        line: 0,
    });
    cluster.hooks.postrouting.push(net.chains.len() - 1);
    net.nodes.push(cluster);
    if net.node("internet").is_none() {
        let mut c = Node::new("internet", Kind::Cloud);
        c.ifaces.push(Iface::new("eth0", vec![addr(Ipv4Addr::new(203, 0, 113, 1).into(), 24)?]));
        c.ifaces[0].seg = Some("internet".into());
        c.synthetic = true;
        net.nodes.push(c);
    }
    if errors.is_empty() { Ok(()) } else { Err(errors) }
}

/// A stage as a chain of rules. What no rule takes is refused if a policy closes the stage, and goes on otherwise.
fn chain(mut s: Stage, list: &str, scope: &str) -> Chain {
    s.parts.sort_by(|a, b| a.order.total_cmp(&b.order).then_with(|| a.name.cmp(&b.name)));
    let closed = !s.open && s.parts.iter().any(|p| p.closes);
    let name = format!("{list} {}", s.name);
    let file = s.parts.first().map(|p| p.file.clone()).unwrap_or_default();
    let mut rules: Vec<Rule> = s.parts.into_iter().flat_map(|p| p.rules).collect();
    // What a rule passes on must not meet the refusal at the end, so there it is a rule itself.
    let passes = closed && rules.iter().any(|r| r.action == Action::Return);
    if passes {
        let id = format!("{scope}/{name} default deny");
        rules.push(Rule { text: id.clone(), id, line: 0, conds: vec![], action: Action::Drop });
    }
    Chain {
        name,
        scope: scope.into(),
        policy: (closed && !passes).then_some(Action::Drop),
        stateful: true,
        additive: true,
        v6: None,
        file,
        line: 0,
        rules,
    }
}
