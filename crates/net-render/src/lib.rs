//! Draws the network, the way packets take through it, and what the checks say about them.
#![forbid(unsafe_code)]

mod scene;

use net_core::*;
use net_verify::{Diff, Report};
pub use scene::Scene;
use scene::{Anchor, Rgb, Shape, fit};
use std::collections::{BTreeMap, BTreeSet};

const INK: Rgb = [29, 34, 38];
const DIM: Rgb = [98, 107, 114];
const LINE: Rgb = [205, 209, 207];
const WIRE: Rgb = [183, 189, 188];
const GREEN: Rgb = [43, 122, 61];
const RED: Rgb = [198, 40, 40];
const AMBER: Rgb = [179, 98, 0];

const CARD_W: f32 = 158.0;
const CARD_H: f32 = 46.0;
const GAP_X: f32 = 96.0;
const GAP_Y: f32 = 26.0;
const PAD: f32 = 28.0;

/// One line of the list under the drawing, with the way it draws through the network.
struct Row {
    color: Rgb,
    mark: &'static str,
    title: String,
    detail: String,
    path: Vec<String>,
    /// The packets are stopped at the end of the path.
    stopped: bool,
}

struct Card {
    name: String,
    sub: String,
    kind: Kind,
    x: f32,
    y: f32,
    alarm: bool,
}

pub fn report(net: &Network, r: &Report) -> Scene {
    let rows = r.asserts.iter().map(|c| {
        // Green arrives as it should, red arrives though it must not, amber is stopped.
        let color = match (c.expect, c.delivered) {
            _ if c.unknown.is_some() => AMBER,
            (Expect::Blocked, true) if !c.pass => RED,
            (_, true) if c.pass => GREEN,
            _ => AMBER,
        };
        Row {
            color,
            mark: if c.pass {
                "PASS"
            } else if c.unknown.is_some() {
                "????"
            } else {
                "FAIL"
            },
            title: c.assert.clone(),
            detail: c.reason.clone(),
            path: c.path.clone(),
            stopped: !c.delivered,
        }
    });
    let rows: Vec<Row> = rows
        .chain(r.findings.iter().filter(|f| f.level != Level::Info).map(|f| Row {
            color: if f.level == Level::Error { RED } else { AMBER },
            mark: if f.level == Level::Error { "ERROR" } else { "WARN" },
            title: f.message.clone(),
            detail: if f.line > 0 { format!("line {}", f.line) } else { String::new() },
            path: vec![],
            stopped: false,
        }))
        .collect();
    let alarms = r.findings.iter().filter(|f| f.level == Level::Error).map(|f| f.node.clone()).collect();
    let title = match (r.failed, r.ok) {
        (0, true) if r.passed == 0 => "No errors found".into(),
        (0, true) => format!("All {} assertions hold", r.passed),
        (0, false) => "The configuration has errors".into(),
        (f, _) if r.unknown > 0 => format!("{f} of {} assertions do not hold", f + r.passed),
        (f, _) => format!("{f} of {} assertions fail", f + r.passed),
    };
    draw(net, &title, rows, &alarms)
}

pub fn changes(new: &Network, d: &Diff) -> Scene {
    let row = |c: &net_verify::Change, plus: bool| Row {
        color: match (plus, c.outside) {
            (true, true) => RED,
            (true, false) => GREEN,
            _ => AMBER,
        },
        mark: if plus { "OPEN" } else { "SHUT" },
        title: format!("{} -> {}  {}", c.from, c.to, c.service),
        detail: format!("{} -> {}", c.src, c.dst),
        path: c.path.clone(),
        stopped: !plus,
    };
    let rows: Vec<Row> =
        d.newly_allowed.iter().map(|c| row(c, true)).chain(d.newly_blocked.iter().map(|c| row(c, false))).collect();
    let title = if rows.is_empty() {
        "The change lets the same packets through".into()
    } else {
        format!("{} newly allowed, {} newly blocked", d.newly_allowed.len(), d.newly_blocked.len())
    };
    draw(new, &title, rows, &BTreeSet::new())
}

fn draw(net: &Network, title: &str, rows: Vec<Row>, alarms: &BTreeSet<String>) -> Scene {
    let (cards, edges) = layout(net, &rows);
    let at: BTreeMap<&str, &Card> = cards.iter().map(|c| (c.name.as_str(), c)).collect();
    let mut s: Vec<Shape> = vec![];
    let right = cards.iter().map(|c| c.x + CARD_W).fold(0.0, f32::max);
    let bottom = cards.iter().map(|c| c.y + CARD_H).fold(64.0, f32::max);
    const ROW: f32 = 40.0;
    let w = (right + PAD).max(760.0);
    let list = bottom + 34.0;
    const MOST: usize = 40;
    let shown = rows.len().min(MOST);
    let h = list + shown as f32 * ROW + if rows.len() > MOST { 30.0 } else { 0.0 } + if rows.is_empty() { 0.0 } else { 8.0 };
    // Few devices in a wide drawing: put them in the middle.
    let shift = ((w - right - PAD) / 2.0).max(0.0);

    s.push(Shape::Rect { x: 0.0, y: 0.0, w, h, r: 0.0, fill: Some([255, 255, 255]), line: None });
    s.push(Shape::Text {
        x: PAD,
        y: 38.0,
        size: 17.0,
        color: INK,
        bold: true,
        anchor: Anchor::Start,
        text: fit(title, 17.0, w - 2.0 * PAD),
    });
    let join = |a: &Card, b: &Card, off: f32| -> [(f32, f32); 4] {
        if (a.x - b.x).abs() < 1.0 {
            // Same column: bow out to the right.
            let (x, y1, y2) = (a.x + shift + CARD_W, a.y + CARD_H / 2.0 + off, b.y + CARD_H / 2.0 + off);
            let bow = 34.0 + (y1 - y2).abs() * 0.08;
            return [(x, y1), (x + bow, y1), (x + bow, y2), (x, y2)];
        }
        let fwd = a.x < b.x;
        let (x1, x2) = if fwd { (a.x + CARD_W, b.x) } else { (a.x, b.x + CARD_W) };
        let (y1, y2) = (a.y + CARD_H / 2.0 + off, b.y + CARD_H / 2.0 + off);
        let (x1, x2) = (x1 + shift, x2 + shift);
        let m = (x1 + x2) / 2.0;
        [(x1, y1), (m, y1), (m, y2), (x2, y2)]
    };
    for (a, b) in &edges {
        s.push(Shape::Curve { p: join(&cards[*a], &cards[*b], 0.0), color: WIRE, width: 1.5, dash: false, arrow: false });
    }
    // Ways side by side, so that ones that share a wire can be told apart.
    let ways: Vec<&Row> = rows.iter().take(MOST).filter(|r| r.path.len() > 1).collect();
    let mut used: BTreeMap<(String, String), usize> = BTreeMap::new();
    for r in &ways {
        let known: Vec<&Card> = r.path.iter().filter_map(|n| at.get(n.as_str()).copied()).collect();
        for (i, p) in known.windows(2).enumerate() {
            let mut k = (p[0].name.clone(), p[1].name.clone());
            if k.0 > k.1 {
                k = (k.1, k.0);
            }
            let n = used.entry(k).or_default();
            if *n > 6 {
                continue;
            }
            // 0, 5, -5, 10, -10 ...
            let off = (*n).div_ceil(2) as f32 * if *n % 2 == 1 { 5.0 } else { -5.0 };
            *n += 1;
            let last = i + 2 == known.len();
            s.push(Shape::Curve { p: join(p[0], p[1], off), color: r.color, width: 2.0, dash: r.stopped, arrow: last });
        }
    }
    for c in &cards {
        let (x, y) = (c.x + shift, c.y);
        let alarm = c.alarm || alarms.contains(&c.name);
        let r = if c.kind == Kind::Cloud { CARD_H / 2.0 } else { 6.0 };
        let fill = if c.kind == Kind::Router { [241, 243, 241] } else { [255, 255, 255] };
        s.push(Shape::Rect { x, y, w: CARD_W, h: CARD_H, r, fill: Some(fill), line: Some(if alarm { RED } else { LINE }) });
        let m = Anchor::Middle;
        let inner = CARD_W - 20.0;
        let cx = x + CARD_W / 2.0;
        if c.sub.is_empty() {
            s.push(Shape::Text {
                x: cx,
                y: y + 28.0,
                size: 13.0,
                color: INK,
                bold: true,
                anchor: m,
                text: fit(&c.name, 13.0, inner),
            });
        } else {
            s.push(Shape::Text {
                x: cx,
                y: y + 20.0,
                size: 13.0,
                color: INK,
                bold: true,
                anchor: m,
                text: fit(&c.name, 13.0, inner),
            });
            s.push(Shape::Text {
                x: cx,
                y: y + 36.0,
                size: 11.0,
                color: DIM,
                bold: false,
                anchor: m,
                text: fit(&c.sub, 11.0, inner),
            });
        }
    }
    // Where packets are stopped.
    for r in rows.iter().take(MOST).filter(|r| r.stopped) {
        if let Some(c) = r.path.iter().rev().find_map(|n| at.get(n.as_str())) {
            let (x, y) = (c.x + shift + CARD_W - 1.0, c.y + 1.0);
            s.push(Shape::Circle { x, y, r: 8.0, fill: r.color });
            for (dx, dy) in [(3.0, 3.0), (3.0, -3.0)] {
                s.push(Shape::Line { a: (x - dx, y - dy), b: (x + dx, y + dy), color: [255, 255, 255], width: 1.8 });
            }
        }
    }
    let bare = (s.len(), bottom + 12.0, 46.0);
    for (i, r) in rows.iter().take(MOST).enumerate() {
        let y = list + i as f32 * ROW;
        s.push(Shape::Line { a: (PAD, y), b: (w - PAD, y), color: [232, 234, 232], width: 1.0 });
        let color = if r.mark == "PASS" {
            GREEN
        } else if r.mark == "FAIL" {
            RED
        } else {
            r.color
        };
        s.push(Shape::Text { x: PAD, y: y + 17.0, size: 11.0, color, bold: true, anchor: Anchor::Start, text: r.mark.into() });
        if r.path.len() > 1 {
            s.push(Shape::Line { a: (PAD, y + 28.0), b: (PAD + 26.0, y + 28.0), color: r.color, width: 2.0 });
        }
        let x = PAD + 52.0;
        s.push(Shape::Text {
            x,
            y: y + 17.0,
            size: 13.0,
            color: INK,
            bold: false,
            anchor: Anchor::Start,
            text: fit(&r.title, 13.0, w - x - PAD),
        });
        s.push(Shape::Text {
            x,
            y: y + 32.0,
            size: 11.5,
            color: DIM,
            bold: false,
            anchor: Anchor::Start,
            text: fit(&r.detail, 11.5, w - x - PAD),
        });
    }
    if rows.len() > MOST {
        let text = format!("and {} more", rows.len() - MOST);
        s.push(Shape::Text { x: PAD + 52.0, y: h - 14.0, size: 12.0, color: DIM, bold: false, anchor: Anchor::Start, text });
    }
    Scene { w, h, title: title.into(), shapes: s, bare, top: 0.0 }
}

/// Puts devices in columns by their distance from the outside, and orders each column to keep wires short.
fn layout(net: &Network, rows: &[Row]) -> (Vec<Card>, Vec<(usize, usize)>) {
    let mut cards: Vec<Card> = net
        .nodes
        .iter()
        .map(|n| {
            let a: Vec<String> = n.addrs().map(|a| a.addr().to_string()).collect();
            let sub = match a.len() {
                0 => String::new(),
                1 | 2 => a.join(", "),
                k => format!("{} +{}", a[0], k - 1),
            };
            Card { name: n.name.clone(), sub, kind: n.kind, x: 0.0, y: 0.0, alarm: false }
        })
        .collect();
    let (segs, _) = net.segments();
    let mut edges: BTreeSet<(usize, usize)> = BTreeSet::new();
    for seg in &segs {
        let m: Vec<usize> = seg.members.iter().map(|x| x.0).collect();
        let routers: Vec<usize> = m.iter().copied().filter(|n| net.nodes[*n].kind == Kind::Router).collect();
        // Join everybody to the routers on the wire; without one, to the first member.
        for hub in if routers.is_empty() { m.iter().copied().take(1).collect() } else { routers } {
            for &o in &m {
                if o != hub {
                    edges.insert((hub.min(o), hub.max(o)));
                }
            }
        }
    }
    // Subnets that appear in a path have no card yet.
    for r in rows {
        for (i, n) in r.path.iter().enumerate() {
            if cards.iter().any(|c| c.name == *n) || !n.contains('/') || !n.split(',').all(|x| parse_net(x).is_some()) {
                continue;
            }
            cards.push(Card { name: n.clone(), sub: "other hosts".into(), kind: Kind::Host, x: 0.0, y: 0.0, alarm: false });
            let near = if i > 0 { r.path.get(i - 1) } else { r.path.get(1) };
            if let Some(o) = near.and_then(|o| cards.iter().position(|c| c.name == *o)) {
                edges.insert((o, cards.len() - 1));
            }
        }
    }
    let n = cards.len();
    let mut near: Vec<Vec<usize>> = vec![vec![]; n];
    for (a, b) in &edges {
        near[*a].push(*b);
        near[*b].push(*a);
    }
    let mut depth: Vec<Option<usize>> = vec![None; n];
    let mut start: Vec<usize> = (0..n).filter(|i| cards[*i].kind == Kind::Cloud).collect();
    loop {
        if start.is_empty() {
            // Another part, not connected to the rest: start at its busiest device.
            let Some(s) = (0..n).filter(|i| depth[*i].is_none()).max_by_key(|i| (near[*i].len(), std::cmp::Reverse(*i))) else {
                break;
            };
            start.push(s);
        }
        for s in &start {
            depth[*s] = Some(0);
        }
        let mut now = std::mem::take(&mut start);
        while !now.is_empty() {
            let mut next = vec![];
            for a in now {
                for &b in &near[a] {
                    if depth[b].is_none() {
                        depth[b] = depth[a].map(|d| d + 1);
                        next.push(b);
                    }
                }
            }
            now = next;
        }
    }
    let mut cols: Vec<Vec<usize>> = vec![];
    for (i, d) in depth.iter().enumerate() {
        let d = d.unwrap_or(0);
        cols.resize_with(cols.len().max(d + 1), Vec::new);
        cols[d].push(i);
    }
    // Move each device towards the middle of its neighbours, back and forth a few times.
    let mut rank: Vec<f32> = vec![0.0; n];
    for c in &cols {
        for (k, i) in c.iter().enumerate() {
            rank[*i] = k as f32 - c.len() as f32 / 2.0;
        }
    }
    for round in 0..6 {
        let order: Vec<usize> = if round % 2 == 0 { (0..cols.len()).collect() } else { (0..cols.len()).rev().collect() };
        for c in order {
            let mid = |i: usize| {
                let l: Vec<f32> = near[i].iter().filter(|j| depth[**j] != depth[i]).map(|j| rank[*j]).collect();
                if l.is_empty() { rank[i] } else { l.iter().sum::<f32>() / l.len() as f32 }
            };
            let mut keyed: Vec<(f32, usize)> = cols[c].iter().map(|i| (mid(*i), *i)).collect();
            keyed.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
            cols[c] = keyed.iter().map(|k| k.1).collect();
            for (k, i) in cols[c].iter().enumerate() {
                rank[*i] = k as f32 - cols[c].len() as f32 / 2.0;
            }
        }
    }
    let tall = cols.iter().map(Vec::len).max().unwrap_or(0) as f32;
    let full = tall * (CARD_H + GAP_Y) - GAP_Y;
    for (d, c) in cols.iter().enumerate() {
        let mine = c.len() as f32 * (CARD_H + GAP_Y) - GAP_Y;
        for (k, i) in c.iter().enumerate() {
            cards[*i].x = PAD + d as f32 * (CARD_W + GAP_X);
            cards[*i].y = 64.0 + (full - mine) / 2.0 + k as f32 * (CARD_H + GAP_Y);
        }
    }
    (cards, edges.into_iter().collect())
}
