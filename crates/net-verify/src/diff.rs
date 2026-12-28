//! What a change lets through that was stopped before, and the other way round.

use crate::checks::{Options, Report, check};
use crate::sim::*;
use crate::space::*;
use net_core::*;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Serialize)]
pub struct Change {
    pub from: String,
    pub to: String,
    pub src: String,
    pub dst: String,
    pub service: String,
    /// An example.
    pub packet: String,
    /// The sender is outside the network.
    pub outside: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<RuleRef>,
    /// The way of the example.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub path: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Diff {
    /// False when the outside gets in somewhere new, or the new configuration has errors the old one did not have.
    pub ok: bool,
    pub newly_allowed: Vec<Change>,
    pub newly_blocked: Vec<Change>,
    /// Assertions that passed before and fail now.
    pub broken: Vec<String>,
    pub fixed: Vec<String>,
    pub new_findings: Vec<Finding>,
    /// More changes were found than are listed.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    #[serde(skip)]
    pub after: Option<Report>,
}

type Key = (String, String);

/// By sender and receiver, the packets as sent. The start is kept to explain them.
fn flows(e: &mut Engine) -> BTreeMap<Key, (Start, Set)> {
    let mut out: BTreeMap<Key, (Start, Set)> = BTreeMap::new();
    for s in e.starts() {
        let src = e.home(s);
        let from = e.start_name(s);
        for x in e.send(s, src) {
            let to = match x.fate {
                Fate::Accepted(n) if Start::Node(n) != s => e.net.nodes[n].name.clone(),
                Fate::Subnet(n, i) => e.start_name(Start::Segment(e.of[n][i])),
                _ => continue,
            };
            if to == from {
                continue;
            }
            let o = out.entry((from.clone(), to)).or_insert((s, 0));
            let old = if o.1 == 0 { e.sp.none() } else { o.1 };
            o.1 = e.sp.or(old, x.flow.orig);
        }
    }
    out
}

const LIMIT: usize = 200;

pub fn diff(old: &Network, new: &Network) -> Diff {
    let mut e = Engine::new(old);
    let a = flows(&mut e);
    let hooks = ["input", "forward", "output"];
    // Rule files without a network around them are compared chain by chain.
    let bare = |net: &Network| -> Vec<(usize, String)> {
        net.nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| n.ifaces.is_empty() && n.kind == Kind::Router)
            .map(|(i, n)| (i, n.name.clone()))
            .collect()
    };
    let mut pa: BTreeMap<Key, Set> = BTreeMap::new();
    for (i, n) in bare(old) {
        for h in hooks {
            let s = e.policy(i, h);
            pa.insert((n.clone(), h.into()), s);
        }
    }
    let ports_a: Vec<String> = (0..256).map(|i| e.port_name(i).to_string()).collect();
    let sp = std::mem::take(&mut e.sp);
    let mut e = Engine::with(new, sp);
    let b = flows(&mut e);
    let none = e.sp.none();
    let mut truncated = false;
    let (mut allowed, mut gone) = (vec![], vec![]);
    for key in a.keys().chain(b.keys()).collect::<BTreeSet<_>>() {
        let (sa, sb) = (a.get(key), b.get(key));
        let (x, y) = (sa.map_or(none, |s| s.1), sb.map_or(none, |s| s.1));
        if x == y {
            continue;
        }
        for (set, plus) in [(e.sp.minus(y, x), true), (e.sp.minus(x, y), false)] {
            let (blocks, cut) = e.sp.blocks(set, LIMIT);
            truncated |= cut;
            for bl in blocks {
                let one = block_set(&mut e.sp, &bl);
                let Some(p) = e.sp.pick(one) else { continue };
                // The rule that decides about it now.
                let from = if plus { sb.map(|s| s.0) } else { start_named(&e, &key.0) };
                let mut path = vec![];
                let rule = from.and_then(|s| {
                    let ends = e.explain(s, &p);
                    if let Some(x) = ends.iter().find(|x| x.fate.delivered() == plus) {
                        path = e.path_names(&x.flow);
                        if matches!(s, Start::Segment(_)) {
                            path.insert(0, e.start_name(s));
                        }
                    }
                    let id = if plus {
                        ends.iter().filter(|x| x.fate.delivered()).find_map(|x| e.let_through(x))
                    } else {
                        ends.iter().find_map(|x| if let Fate::Denied(_, id) = x.fate { Some(id) } else { None })
                    };
                    id.map(|id| e.rule_text(id)).map(|(rule, line)| RuleRef { rule, line })
                });
                let net = if plus { new } else { old };
                // Say `any` instead of taking the inside out of all addresses there are.
                let everybody = from.is_some_and(|s| {
                    let home = e.home(s);
                    let rest = [DST, PROTO, DPORT, SPORT, EST, IIF, OIF];
                    let (h, o) = (e.sp.forget(home, &rest), e.sp.forget(one, &rest));
                    let fam = e.sp.family(bl.v6);
                    e.sp.and(h, fam) == o
                });
                let src = match from {
                    Some(Start::Segment(_)) if everybody => key.0.clone(),
                    Some(Start::Node(n)) if everybody && new.nodes[n].kind == Kind::Cloud => "any".into(),
                    _ => bl.src_text(),
                };
                let c = Change {
                    from: key.0.clone(),
                    to: key.1.clone(),
                    src,
                    dst: bl.dst_text(),
                    service: bl.service(),
                    packet: p.to_string(),
                    outside: net.node(&key.0).is_some_and(|n| net.nodes[n].kind == Kind::Cloud),
                    rule,
                    path,
                };
                if plus { &mut allowed } else { &mut gone }.push(c);
            }
        }
    }
    let ports_b: Vec<String> = (0..256).map(|i| e.port_name(i).to_string()).collect();
    for (i, n) in bare(new) {
        for h in hooks {
            let key = (n.clone(), h.to_string());
            let Some(&x) = pa.get(&key).or(if bare(old).len() == 1 { pa.iter().find(|p| p.0.1 == h).map(|p| p.1) } else { None })
            else {
                continue;
            };
            let y = e.policy(i, h);
            if x == y {
                continue;
            }
            for (set, plus) in [(e.sp.minus(y, x), true), (e.sp.minus(x, y), false)] {
                // Interface numbers mean different names in the two files, so only compare them when they agree.
                let set = if ports_a == ports_b { set } else { e.sp.forget(set, &[IIF, OIF]) };
                let (blocks, cut) = e.sp.blocks(set, LIMIT);
                truncated |= cut;
                for bl in blocks {
                    let one = block_set(&mut e.sp, &bl);
                    let Some(p) = e.sp.pick(one) else { continue };
                    let side = |l: &[(u128, u128)], what: &str| match l {
                        [(0, 255)] => String::new(),
                        l => {
                            let mut v: Vec<&str> =
                                l.iter().flat_map(|(a, b)| *a..=*b).map(|i| ports_b[i as usize].as_str()).collect();
                            v.dedup();
                            v.truncate(6);
                            format!(" {what} {}", v.join(","))
                        }
                    };
                    let place = format!("{h}{}{}", side(&bl.iif, "in"), side(&bl.oif, "out"));
                    let public = private_nets();
                    let c = Change {
                        from: place,
                        to: n.clone(),
                        src: bl.src_text(),
                        dst: bl.dst_text(),
                        service: bl.service(),
                        packet: p.to_string(),
                        outside: h != "output" && !public.iter().any(|n| n.contains(&p.src)),
                        rule: None,
                        path: vec![],
                    };
                    if plus { &mut allowed } else { &mut gone }.push(c);
                }
            }
        }
    }
    let (ra, rb) = (check(old, Options::default()), check(new, Options::default()));
    let passes = |r: &Report, t: &str| r.asserts.iter().find(|c| c.assert == t).map(|c| c.pass);
    let broken: Vec<String> =
        rb.asserts.iter().filter(|c| !c.pass && passes(&ra, &c.assert) != Some(false)).map(|c| c.assert.clone()).collect();
    let fixed = rb.asserts.iter().filter(|c| c.pass && passes(&ra, &c.assert) == Some(false)).map(|c| c.assert.clone()).collect();
    let new_findings: Vec<Finding> =
        rb.findings.iter().filter(|f| !ra.findings.iter().any(|g| g.code == f.code && g.message == f.message)).cloned().collect();
    let ok = broken.is_empty() && !allowed.iter().any(|c| c.outside) && new_findings.iter().all(|f| f.level != Level::Error);
    // What the outside can do comes first.
    allowed.sort_by_key(|c| !c.outside);
    Diff { ok, newly_allowed: allowed, newly_blocked: gone, broken, fixed, new_findings, truncated, after: Some(rb) }
}

fn start_named(e: &Engine, name: &str) -> Option<Start> {
    e.starts().into_iter().find(|s| e.start_name(*s) == name)
}

fn block_set(sp: &mut Space, b: &Block) -> Set {
    let mut s = sp.family(b.v6);
    for (f, l) in [(DST, &b.dst), (SRC, &b.src), (PROTO, &b.proto), (DPORT, &b.dport), (SPORT, &b.sport)] {
        let mut t = sp.none();
        for (x, y) in l {
            let r = if (*x, *y) == (0, u128::MAX) { sp.all() } else { sp.range(f, *x, *y) };
            t = sp.or(t, r);
        }
        s = sp.and(s, t);
    }
    s
}
