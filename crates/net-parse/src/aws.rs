//! `terraform show -json` of a plan or a state: VPCs, subnets, route tables, security groups and network ACLs.
//!
//! Each subnet gets a router of its own that carries its route table and network ACL. The routers of a VPC share a
//! wire, and the internet gateway sits on it too, translating between public and private addresses as AWS does.

use crate::{ParseError, err};
use net_core::*;
use serde_json::Value;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

struct Res<'a> {
    address: String,
    ty: &'a str,
    v: &'a Value,
    /// The expressions of the configuration, for values that are not known before apply.
    x: Option<&'a Value>,
    module: String,
}

struct Tf<'a> {
    all: Vec<Res<'a>>,
}

fn collect<'a>(m: &'a Value, out: &mut Vec<Res<'a>>) {
    for r in m["resources"].as_array().into_iter().flatten() {
        if r["mode"] == "data" {
            continue;
        }
        let address = r["address"].as_str().unwrap_or("").to_string();
        let ty = r["type"].as_str().unwrap_or("");
        let module = address.split_once(ty).map_or("", |x| x.0).to_string();
        out.push(Res { address, ty, v: &r["values"], x: None, module });
    }
    for c in m["child_modules"].as_array().into_iter().flatten() {
        collect(c, out);
    }
}

/// `aws_subnet.a[0]` and `aws_subnet.a["x"]` without the index.
fn bare(a: &str) -> String {
    let mut out = String::new();
    let mut depth = 0;
    for c in a.chars() {
        match c {
            '[' => depth += 1,
            ']' => depth -= 1,
            c if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out
}

fn config<'a>(m: &'a Value, prefix: &str, out: &mut BTreeMap<String, &'a Value>) {
    for r in m["resources"].as_array().into_iter().flatten() {
        out.insert(format!("{prefix}{}", r["address"].as_str().unwrap_or("")), &r["expressions"]);
    }
    for (name, c) in m["module_calls"].as_object().into_iter().flatten() {
        config(&c["module"], &format!("{prefix}module.{name}."), out);
    }
}

impl<'a> Tf<'a> {
    fn of(&self, ty: &'static str) -> impl Iterator<Item = &Res<'a>> {
        self.all.iter().filter(move |r| r.ty == ty)
    }

    /// Which resources a value names, by id, or by reference when the id is not known yet.
    fn links(&self, r: &Res, v: &Value, x: Option<&Value>, ty: &str) -> Vec<String> {
        let ids: Vec<&str> = match v {
            Value::String(s) => vec![s],
            Value::Array(l) => l.iter().filter_map(Value::as_str).collect(),
            _ => vec![],
        };
        let mut out: Vec<String> = ids
            .iter()
            .filter_map(|id| self.all.iter().find(|q| q.ty == ty && (q.v["id"] == **id || q.v["name"] == **id)))
            .map(|q| q.address.clone())
            .collect();
        if out.is_empty() {
            for f in x.and_then(|x| x["references"].as_array()).into_iter().flatten().filter_map(Value::as_str) {
                let full = format!("{}{f}", r.module);
                let names = |q: &&Res| {
                    let exact = full == q.address || full.starts_with(&format!("{}.", q.address));
                    exact
                        || (!full.contains('[')
                            && (bare(&q.address) == full || full.starts_with(&format!("{}.", bare(&q.address)))))
                };
                for q in self.all.iter().filter(|q| q.ty == ty).filter(names) {
                    if !out.contains(&q.address) {
                        out.push(q.address.clone());
                    }
                }
            }
        }
        out
    }
    fn link(&self, r: &Res, key: &str, ty: &str) -> Vec<String> {
        self.links(r, &r.v[key], r.x.map(|x| &x[key]), ty)
    }
}

/// One permission, from whichever of the four ways to write it.
struct Perm {
    id: String,
    ingress: bool,
    proto: String,
    from: i64,
    to: i64,
    nets: Vec<IpNet>,
    groups: Vec<String>,
}

fn text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => String::new(),
    }
}

fn number(v: &Value) -> i64 {
    v.as_i64().or_else(|| v.as_str()?.parse().ok()).unwrap_or(0)
}

fn cidrs(v: &Value) -> Vec<IpNet> {
    match v {
        Value::Array(l) => l.iter().filter_map(|x| parse_net(x.as_str()?)).collect(),
        Value::String(s) => parse_net(s).into_iter().collect(),
        _ => vec![],
    }
}

/// Protocol and ports as conditions; `None` when they make no sense.
fn service(proto: &str, from: i64, to: i64) -> Option<Vec<Cond>> {
    if matches!(proto, "-1" | "all" | "") {
        return Some(vec![]);
    }
    let p = proto_number(proto)?;
    let mut l = vec![Cond::Proto(vec![p], false)];
    if matches!(p, TCP | UDP) && (from, to) != (0, 65535) && from >= 0 {
        l.push(Cond::Dport(vec![(u16::try_from(from).ok()?, u16::try_from(to).ok()?)], false));
    } else if p == ICMP && from > 0 {
        l.push(Cond::Dport(vec![(from as u16, from as u16)], false));
    }
    Some(l)
}

pub fn parse(net: &mut Network, file: &str, input: &str) -> Result<(), Vec<ParseError>> {
    let bad = |m: String| vec![err(file, 0, m)];
    let root: Value =
        serde_json::from_str(input).map_err(|e| vec![err(file, e.line() as u32, format!("not valid JSON: {e}"))])?;
    let module = [&root["planned_values"]["root_module"], &root["values"]["root_module"]].into_iter().find(|m| m.is_object());
    let module = module
        .ok_or_else(|| bad("this is not the output of `terraform show -json`: it has no planned_values and no values".into()))?;
    let mut all = vec![];
    collect(module, &mut all);
    let mut cfg = BTreeMap::new();
    config(&root["configuration"]["root_module"], "", &mut cfg);
    for r in &mut all {
        r.x = cfg.get(&bare(&r.address)).copied();
    }
    let tf = Tf { all };
    let constant = |e: &Value| e.get("constant_value").cloned().unwrap_or(Value::Null);

    // ---- Security groups ----
    let mut perms: BTreeMap<String, Vec<Perm>> = BTreeMap::new();
    for g in tf.all.iter().filter(|r| matches!(r.ty, "aws_security_group" | "aws_default_security_group")) {
        let l = perms.entry(g.address.clone()).or_default();
        for (key, ingress) in [("ingress", true), ("egress", false)] {
            let known = g.v[key].as_array().filter(|a| !a.is_empty());
            // When a block refers to something that does not exist yet, the plan leaves the whole list out.
            let blocks: Vec<(Value, Option<&Value>)> = match (known, g.x.and_then(|x| x[key].as_array())) {
                (Some(a), _) => a.iter().map(|b| (b.clone(), None)).collect(),
                (None, Some(x)) => x
                    .iter()
                    .map(|b| {
                        let o = b.as_object().into_iter().flatten().map(|(k, e)| (k.clone(), constant(e))).collect();
                        (Value::Object(o), Some(b))
                    })
                    .collect(),
                _ => vec![],
            };
            for (i, (b, x)) in blocks.iter().enumerate() {
                let mut nets = cidrs(&b["cidr_blocks"]);
                nets.extend(cidrs(&b["ipv6_cidr_blocks"]));
                let mut groups = tf.links(g, &b["security_groups"], x.map(|x| &x["security_groups"]), "aws_security_group");
                if b["self"] == true {
                    groups.push(g.address.clone());
                }
                let from = number(&b["from_port"]);
                let to = number(&b["to_port"]);
                l.push(Perm {
                    id: format!("{} {key}[{i}]", g.address),
                    ingress,
                    proto: text(&b["protocol"]),
                    from,
                    to,
                    nets,
                    groups,
                });
            }
        }
    }
    for r in &tf.all {
        let (ingress, old) = match r.ty {
            "aws_security_group_rule" => (r.v["type"] != "egress", true),
            "aws_vpc_security_group_ingress_rule" => (true, false),
            "aws_vpc_security_group_egress_rule" => (false, false),
            _ => continue,
        };
        let (mut nets, groups) = if old {
            let mut n = cidrs(&r.v["cidr_blocks"]);
            n.extend(cidrs(&r.v["ipv6_cidr_blocks"]));
            (n, tf.link(r, "source_security_group_id", "aws_security_group"))
        } else {
            let mut n = cidrs(&r.v["cidr_ipv4"]);
            n.extend(cidrs(&r.v["cidr_ipv6"]));
            (n, tf.link(r, "referenced_security_group_id", "aws_security_group"))
        };
        nets.dedup();
        let proto = text(&r.v[if old { "protocol" } else { "ip_protocol" }]);
        for g in tf.link(r, "security_group_id", "aws_security_group") {
            let mut groups = groups.clone();
            if r.v["self"] == true {
                groups.push(g.clone());
            }
            let (from, to) = (number(&r.v["from_port"]), number(&r.v["to_port"]));
            perms.entry(g).or_default().push(Perm {
                id: r.address.clone(),
                ingress,
                proto: proto.clone(),
                from,
                to,
                nets: nets.clone(),
                groups,
            });
        }
    }

    // ---- Subnets ----
    struct Subnet {
        address: String,
        vpc: String,
        nets: Vec<IpNet>,
        public_ips: bool,
        next: u32,
    }
    let vpc_of = |r: &Res| tf.link(r, "vpc_id", "aws_vpc").into_iter().next().unwrap_or_else(|| text(&r.v["vpc_id"]));
    let mut subnets: Vec<Subnet> = vec![];
    for s in tf.of("aws_subnet") {
        let nets = cidrs(&s.v["cidr_block"]);
        if nets.is_empty() {
            continue;
        }
        let public_ips = s.v["map_public_ip_on_launch"] == true;
        subnets.push(Subnet { address: s.address.clone(), vpc: vpc_of(s), nets, public_ips, next: 10 });
    }

    // ---- Machines ----
    struct Machine {
        address: String,
        subnet: usize,
        ip: IpAddr,
        public: Option<IpAddr>,
        groups: Vec<String>,
        sensitive: bool,
    }
    let mut machines: Vec<Machine> = vec![];
    let mut count = 0u8;
    for r in &tf.all {
        let (subs, groups, public, sensitive) = match r.ty {
            "aws_instance" => (
                tf.link(r, "subnet_id", "aws_subnet"),
                [tf.link(r, "vpc_security_group_ids", "aws_security_group"), tf.link(r, "security_groups", "aws_security_group")]
                    .concat(),
                r.v["associate_public_ip_address"].as_bool(),
                false,
            ),
            "aws_db_instance" | "aws_rds_cluster" => {
                let g = tf.link(r, "db_subnet_group_name", "aws_db_subnet_group");
                let s = tf
                    .of("aws_db_subnet_group")
                    .filter(|x| g.contains(&x.address))
                    .flat_map(|x| tf.link(x, "subnet_ids", "aws_subnet"));
                (
                    s.collect(),
                    tf.link(r, "vpc_security_group_ids", "aws_security_group"),
                    Some(r.v["publicly_accessible"] == true),
                    true,
                )
            }
            "aws_elasticache_cluster" | "aws_elasticache_replication_group" => {
                let g = tf.link(r, "subnet_group_name", "aws_elasticache_subnet_group");
                let s = tf
                    .of("aws_elasticache_subnet_group")
                    .filter(|x| g.contains(&x.address))
                    .flat_map(|x| tf.link(x, "subnet_ids", "aws_subnet"));
                (s.collect(), tf.link(r, "security_group_ids", "aws_security_group"), Some(false), true)
            }
            "aws_lb" | "aws_alb" => (
                tf.link(r, "subnets", "aws_subnet"),
                tf.link(r, "security_groups", "aws_security_group"),
                Some(r.v["internal"] != true),
                false,
            ),
            _ => continue,
        };
        let Some(s) = subs.first().and_then(|a| subnets.iter().position(|s| s.address == *a)).or(if subnets.len() == 1 {
            Some(0)
        } else {
            None
        }) else {
            net.notes.push(
                Finding::new("no-subnet", Level::Warning, format!("{} is left out: its subnet is not in this file", r.address))
                    .at(file, 0),
            );
            continue;
        };
        let sub = &mut subnets[s];
        let IpNet::V4(range) = sub.nets[0] else { continue };
        let ip = r.v["private_ip"].as_str().and_then(|x| x.parse().ok()).unwrap_or_else(|| {
            sub.next += 1;
            IpAddr::V4(Ipv4Addr::from(u32::from(range.network()) + (sub.next - 1) % (1 << (32 - range.prefix_len().min(30)))))
        });
        let eip = tf.of("aws_eip").any(|e| tf.link(e, "instance", "aws_instance").contains(&r.address));
        count += 1;
        let given = r.v["public_ip"].as_str().and_then(|x| x.parse().ok());
        let public = if given.is_some() || eip || public.unwrap_or(sub.public_ips) {
            Some(given.unwrap_or(IpAddr::V4(Ipv4Addr::new(198, 51, 100, count))))
        } else {
            None
        };
        machines.push(Machine { address: r.address.clone(), subnet: s, ip, public, groups, sensitive });
    }

    // ---- Chains of the security groups ----
    let members =
        |g: &str| machines.iter().filter(|m| m.groups.iter().any(|x| x == g)).map(|m| IpNet::from(m.ip)).collect::<Vec<_>>();
    let rules_for = |groups: &[String], ingress: bool| -> Vec<Rule> {
        let mut out = vec![];
        for p in groups.iter().filter_map(|g| perms.get(g)).flatten().filter(|p| p.ingress == ingress) {
            let mut nets = p.nets.clone();
            nets.extend(p.groups.iter().flat_map(|g| members(g)));
            let Some(mut conds) = service(&p.proto, p.from, p.to) else { continue };
            conds.push(if ingress { Cond::Src(nets, false) } else { Cond::Dst(nets, false) });
            out.push(Rule { id: p.id.clone(), line: 0, text: p.id.clone(), conds, action: Action::Accept });
        }
        out
    };
    let chain = |name: &str, scope: &str, rules: Vec<Rule>, group: bool| Chain {
        name: name.into(),
        scope: scope.into(),
        rules,
        policy: Some(Action::Drop),
        stateful: group,
        additive: group,
        v6: None,
        file: file.into(),
        line: 0,
    };
    let push = |net: &mut Network, c: Chain| {
        net.chains.push(c);
        net.chains.len() - 1
    };

    // ---- Network ----
    let any4: IpNet = "0.0.0.0/0".parse().expect("constant");
    let core = |i: usize| IpAddr::V4(Ipv4Addr::new(169, 254, (i / 200) as u8, (i % 200 + 10) as u8));
    let route =
        |dst: IpNet, via: IpAddr| Route { dst, via: Via::Ip(via), distance: 1, vrf: String::new(), file: file.into(), line: 0 };
    let mut gateways: BTreeMap<String, (String, usize)> = BTreeMap::new();
    for (i, g) in tf.of("aws_internet_gateway").enumerate() {
        let vpc = tf
            .of("aws_internet_gateway_attachment")
            .find(|a| tf.link(a, "internet_gateway_id", "aws_internet_gateway").contains(&g.address))
            .map_or_else(|| vpc_of(g), vpc_of);
        gateways.insert(vpc, (g.address.clone(), i));
    }
    let igw_ip = |i: usize| IpAddr::V4(Ipv4Addr::new(169, 254, 255, (i % 250 + 1) as u8));
    let mut masked: BTreeMap<String, Vec<IpNet>> = BTreeMap::new();
    for (i, s) in subnets.iter().enumerate() {
        let mut n = Node::new(format!("{}.router", s.address), Kind::Router);
        n.synthetic = true;
        let IpNet::V4(range) = s.nets[0] else { continue };
        let gw = IpAddr::V4(Ipv4Addr::from(u32::from(range.network()) + 1));
        let mut hosts = Iface::new("hosts", vec![IpNet::new(gw, range.prefix_len()).map_err(|_| bad("bad subnet".into()))?]);
        hosts.seg = Some(s.address.clone());
        let mut wire = Iface::new("vpc", vec![IpNet::new(core(i), 16).map_err(|_| bad("too many subnets".into()))?]);
        wire.seg = Some(format!("vpc {}", s.vpc));
        // Network ACLs: numbered, first match wins, and they do not remember connections.
        let acl = tf
            .of("aws_network_acl")
            .find(|a| {
                tf.link(a, "subnet_ids", "aws_subnet").contains(&s.address)
                    || tf.of("aws_network_acl_association").any(|x| {
                        tf.link(x, "subnet_id", "aws_subnet").contains(&s.address)
                            && tf.link(x, "network_acl_id", "aws_network_acl").contains(&a.address)
                    })
            })
            .or_else(|| tf.of("aws_default_network_acl").find(|a| a.v["vpc_id"].is_null() || vpc_of(a) == s.vpc));
        if let Some(a) = acl {
            for (key, dir) in [("ingress", "to"), ("egress", "from")] {
                let mut l: Vec<(i64, Rule)> = vec![];
                let mut add = |no: i64, id: String, v: &Value, action: &Value| {
                    let mut nets = cidrs(&v["cidr_block"]);
                    nets.extend(cidrs(&v["ipv6_cidr_block"]));
                    let Some(mut conds) = service(&text(&v["protocol"]), number(&v["from_port"]), number(&v["to_port"])) else {
                        return;
                    };
                    conds.push(if key == "ingress" { Cond::Src(nets, false) } else { Cond::Dst(nets, false) });
                    let action = if action.as_str().is_some_and(|a| a.eq_ignore_ascii_case("allow")) {
                        Action::Accept
                    } else {
                        Action::Drop
                    };
                    l.push((no, Rule { text: id.clone(), id, line: 0, conds, action }));
                };
                for b in a.v[key].as_array().into_iter().flatten() {
                    let no = number(&b["rule_no"]);
                    add(no, format!("{} {key} {no}", a.address), b, &b["action"]);
                }
                for r in
                    tf.of("aws_network_acl_rule").filter(|r| tf.link(r, "network_acl_id", "aws_network_acl").contains(&a.address))
                {
                    if (r.v["egress"] == true) == (key == "egress") {
                        add(number(&r.v["rule_number"]), r.address.clone(), r.v, &r.v["rule_action"]);
                    }
                }
                l.sort_by_key(|x| x.0);
                let c = push(
                    net,
                    chain(key, &format!("{} {dir} {}", a.address, s.address), l.into_iter().map(|x| x.1).collect(), false),
                );
                if key == "ingress" { &mut hosts.acl_out } else { &mut hosts.acl_in }.push(c);
            }
        }
        n.ifaces = vec![hosts, wire];
        for (j, o) in subnets.iter().enumerate().filter(|(j, o)| *j != i && o.vpc == s.vpc) {
            n.routes.extend(o.nets.iter().map(|d| route(*d, core(j))));
        }
        // The route table: its own, or the main one of the VPC.
        let table = tf
            .of("aws_route_table_association")
            .find(|a| tf.link(a, "subnet_id", "aws_subnet").contains(&s.address))
            .and_then(|a| tf.link(a, "route_table_id", "aws_route_table").into_iter().next())
            .or_else(|| {
                let m = tf.of("aws_main_route_table_association").find(|a| vpc_of(a) == s.vpc)?;
                tf.link(m, "route_table_id", "aws_route_table").into_iter().next()
            })
            .or_else(|| tf.of("aws_default_route_table").next().map(|t| t.address.clone()));
        let mut ways: Vec<(Vec<IpNet>, bool, bool)> = vec![];
        for t in tf.all.iter().filter(|t| Some(&t.address) == table.as_ref()) {
            let known = t.v["route"].as_array().filter(|a| !a.is_empty());
            let from_cfg = t.x.and_then(|x| x["route"].as_array());
            match (known, from_cfg) {
                (Some(l), _) => ways.extend(l.iter().map(|r| {
                    let igw = r["gateway_id"].as_str().is_some_and(|g| !g.is_empty() && g != "local");
                    let nat = r["nat_gateway_id"].as_str().is_some_and(|g| !g.is_empty());
                    ([cidrs(&r["cidr_block"]), cidrs(&r["ipv6_cidr_block"])].concat(), igw, nat)
                })),
                (None, Some(l)) => ways.extend(l.iter().map(|r| {
                    let has = |k: &str, ty: &str| !tf.links(t, &Value::Null, Some(&r[k]), ty).is_empty();
                    (
                        cidrs(&constant(&r["cidr_block"])),
                        has("gateway_id", "aws_internet_gateway"),
                        has("nat_gateway_id", "aws_nat_gateway"),
                    )
                })),
                _ => {}
            }
        }
        for r in tf
            .of("aws_route")
            .filter(|r| tf.link(r, "route_table_id", "aws_route_table").iter().any(|t| Some(t) == table.as_ref()))
        {
            let set = |k: &str, ty: &str| r.v[k].as_str().is_some_and(|s| !s.is_empty()) || !tf.link(r, k, ty).is_empty();
            ways.push((
                cidrs(&r.v["destination_cidr_block"]),
                set("gateway_id", "aws_internet_gateway"),
                set("nat_gateway_id", "aws_nat_gateway"),
            ));
        }
        for (dst, igw, nat) in ways {
            if let Some((_, k)) = gateways.get(&s.vpc).filter(|_| igw || nat) {
                n.routes.extend(dst.iter().map(|d| route(*d, igw_ip(*k))));
                if nat {
                    masked.entry(s.vpc.clone()).or_default().extend(&s.nets);
                }
            }
        }
        net.groups.insert(s.address.clone(), s.nets.clone());
        net.nodes.push(n);
    }
    for m in &machines {
        let mut n = Node::new(m.address.clone(), Kind::Host);
        n.sensitive = m.sensitive;
        let s = &subnets[m.subnet];
        let IpNet::V4(range) = s.nets[0] else { continue };
        let mut f = Iface::new("eth0", vec![IpNet::new(m.ip, range.prefix_len()).map_err(|_| bad("bad address".into()))?]);
        f.seg = Some(s.address.clone());
        n.routes.push(route(any4, Ipv4Addr::from(u32::from(range.network()) + 1).into()));
        // Without a group of its own a machine is in the default group, which lets its members talk and all traffic out.
        if m.groups.is_empty() {
            let mates: Vec<IpNet> = machines.iter().filter(|x| x.groups.is_empty()).map(|x| x.ip.into()).collect();
            let r = Rule {
                id: "default security group".into(),
                line: 0,
                text: "default security group".into(),
                conds: vec![Cond::Src(mates, false)],
                action: Action::Accept,
            };
            f.acl_in.push(push(net, chain("ingress", &m.address, vec![r], true)));
        } else {
            f.acl_in.push(push(net, chain("ingress", &m.address, rules_for(&m.groups, true), true)));
            f.acl_out.push(push(net, chain("egress", &m.address, rules_for(&m.groups, false), true)));
        }
        n.ifaces.push(f);
        net.nodes.push(n);
    }
    // Groups that nothing uses are still worth a look.
    for g in perms.keys().filter(|g| !machines.iter().any(|m| m.groups.contains(g))) {
        let mut n = Node::new(g.clone(), Kind::Router);
        n.synthetic = true;
        for (ingress, name) in [(true, "ingress"), (false, "egress")] {
            let c = push(net, chain(name, g, rules_for(std::slice::from_ref(g), ingress), true));
            if ingress { &mut n.hooks.input } else { &mut n.hooks.output }.push(c);
        }
        net.nodes.push(n);
    }
    for (vpc, (address, i)) in &gateways {
        let mut n = Node::new(address.clone(), Kind::Router);
        n.synthetic = true;
        let mut wire = Iface::new("vpc", vec![IpNet::new(igw_ip(*i), 16).map_err(|_| bad("bad gateway".into()))?]);
        wire.seg = Some(format!("vpc {vpc}"));
        let own = IpAddr::V4(Ipv4Addr::new(203, 0, 113, (*i % 250 + 2) as u8));
        let mut wan = Iface::new("internet", vec![IpNet::new(own, 24).map_err(|_| bad("bad gateway".into()))?]);
        wan.seg = Some("internet".into());
        let (mut dnat, mut snat) = (vec![], vec![]);
        for m in machines.iter().filter(|m| subnets[m.subnet].vpc == *vpc) {
            let Some(p) = m.public else { continue };
            wan.addrs.push(p.into());
            let id = format!("public address of {}", m.address);
            let r = |conds, action| Rule { id: id.clone(), line: 0, text: id.clone(), conds, action };
            dnat.push(r(vec![Cond::Dst(vec![p.into()], false)], Action::Dnat(vec![m.ip.into()], None)));
            snat.push(r(
                vec![Cond::Src(vec![m.ip.into()], false), Cond::Oif(vec!["internet".into()], false)],
                Action::Snat(vec![p.into()], None),
            ));
        }
        if let Some(l) = masked.get(vpc) {
            let id = "NAT gateway".to_string();
            let conds = vec![Cond::Src(l.clone(), false), Cond::Oif(vec!["internet".into()], false)];
            snat.push(Rule { id: id.clone(), line: 0, text: id, conds, action: Action::Snat(vec![own.into()], None) });
        }
        for (name, rules, pre) in [("public addresses", dnat, true), ("source addresses", snat, false)] {
            let mut c = chain(name, address, rules, true);
            c.policy = Some(Action::Accept);
            c.stateful = false;
            let c = push(net, c);
            if pre { &mut n.hooks.prerouting } else { &mut n.hooks.postrouting }.push(c);
        }
        n.ifaces = vec![wire, wan];
        n.routes.push(route(any4, Ipv4Addr::new(203, 0, 113, 1).into()));
        for (j, s) in subnets.iter().enumerate().filter(|(_, s)| s.vpc == *vpc) {
            n.routes.extend(s.nets.iter().map(|d| route(*d, core(j))));
        }
        net.nodes.push(n);
    }
    if !gateways.is_empty() && net.node("internet").is_none() {
        let mut c = Node::new("internet", Kind::Cloud);
        c.synthetic = true;
        let mut f = Iface::new("eth0", vec!["203.0.113.1/24".parse().expect("constant")]);
        f.seg = Some("internet".into());
        c.ifaces.push(f);
        net.nodes.push(c);
    }
    Ok(())
}
