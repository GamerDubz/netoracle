//! Runs every file in `fixtures/`. What each one expects was worked out by hand from its text, not copied from a run.
//!
//! A fixture holds several files, each after a line `-- NAME --`. The last one, `want`, has a line for each thing:
//!
//! ```text
//! pass | fail: PART OF THE REASON       one for each assertion, in order
//! unknown: PART OF THE REASON           an assertion that is neither proved nor refuted
//! finding: CODE @MARK                   the line with `#@MARK`, or FILE:LINE, or nothing; all findings must be listed
//! trace PACKET = PART OF THE RESULT
//! allows: FROM -> TO SERVICE            in diffs, between the files old.* and new.*; all must be listed
//! blocks: FROM -> TO SERVICE
//! diff: ok | not ok
//! error: PART OF THE MESSAGE
//! ```

use net_verify::{Options, check, diff, space::Packet};
use std::collections::BTreeMap;

type Files = Vec<(String, String)>;

fn split(text: &str) -> Files {
    let mut out: Files = vec![];
    for l in text.lines() {
        if let Some(n) = l.strip_prefix("-- ").and_then(|l| l.strip_suffix(" --")) {
            out.push((n.into(), String::new()));
        } else if let Some(f) = out.last_mut() {
            f.1 += l;
            f.1 += "\n";
        }
    }
    out
}

fn place(files: &Files, s: &str) -> String {
    let Some(mark) = s.strip_prefix('@') else { return s.into() };
    for (f, t) in files {
        for (i, l) in t.lines().enumerate() {
            if l.split("#@").nth(1).is_some_and(|m| m.trim() == mark) {
                return format!("{f}:{}", i + 1);
            }
        }
    }
    panic!("no mark {mark}");
}

fn load(files: &Files, pick: impl Fn(&str) -> bool) -> Result<net_core::Network, String> {
    // Files that a net-pipe text pulls in by name are not read on their own.
    let named =
        |n: &str| files.iter().any(|(f, t)| f.ends_with(".net") && t.lines().any(|l| l.split_whitespace().last() == Some(n)));
    let some: Files = files.iter().filter(|(n, _)| pick(n) && !named(n)).cloned().collect();
    let find = |n: &str| files.iter().find(|f| f.0 == n).map(|f| f.1.clone()).ok_or(format!("no file {n}"));
    net_parse::parse(&some, &find).map_err(|l| l.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("\n"))
}

fn packet(s: &str) -> Packet {
    let w: Vec<&str> = s.split_whitespace().collect();
    Packet {
        proto: net_core::proto_number(w[0]).unwrap(),
        src: w[1].parse().unwrap(),
        dst: w[2].parse().unwrap(),
        dport: w.get(3).map_or(0, |p| p.parse().unwrap()),
        sport: 50000,
    }
}

fn run(text: &str) -> Result<(), String> {
    let files = split(text);
    let want = files.iter().find(|f| f.0 == "want").ok_or("no want")?.1.clone();
    let files: Files = files.into_iter().filter(|f| f.0 != "want").collect();
    let mut asserts = vec![];
    let mut by: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for l in want.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        if l == "pass" || l.starts_with("fail") || l.starts_with("unknown") {
            asserts.push(l.to_string());
        } else if let Some(p) = l.strip_prefix("trace ") {
            by.entry("trace").or_default().push(p.into());
        } else {
            let (k, v) = l.split_once(':').ok_or(format!("cannot read `{l}`"))?;
            by.entry(k).or_default().push(v.trim().into());
        }
    }
    let mut take = |k: &str| by.remove(k).unwrap_or_default();
    let is_diff = files.iter().any(|f| f.0.starts_with("old."));
    let mut wrong = vec![];
    if let Some(e) = take("error").first() {
        return match load(&files, |_| true) {
            Ok(_) => Err("no error".into()),
            Err(m) if m.contains(e) => Ok(()),
            Err(m) => Err(format!("another error: {m}")),
        };
    }
    let net = load(&files, |n| !n.starts_with("old."))?;
    let report = if is_diff {
        let old = load(&files, |n| !n.starts_with("new."))?;
        let d = diff(&old, &net);
        for (k, l) in [("allows", &d.newly_allowed), ("blocks", &d.newly_blocked)] {
            let mut got: Vec<String> = l.iter().map(|c| format!("{} -> {} {}", c.from, c.to, c.service)).collect();
            let mut want = take(k);
            got.sort();
            want.sort();
            if got != want {
                wrong.push(format!("{k}\n    want {want:?}\n    got  {got:?}"));
            }
        }
        let ok = if d.ok { "ok" } else { "not ok" };
        if take("diff") != [ok] {
            wrong.push(format!("diff is {ok}: broken {:?}, {:?}", d.broken, d.new_findings));
        }
        d.after.unwrap()
    } else {
        check(&net, Options::default())
    };
    if asserts.len() != report.asserts.len() {
        wrong.push(format!("{} assertions, {} expected", report.asserts.len(), asserts.len()));
    }
    for (w, c) in asserts.iter().zip(&report.asserts) {
        let good = if w == "pass" {
            c.pass
        } else if let Some(w) = w.strip_prefix("unknown:") {
            !c.pass && c.unknown.is_some() && c.reason.contains(w.trim())
        } else {
            !c.pass && c.unknown.is_none() && c.reason.contains(w.trim_start_matches("fail").trim_start_matches(':').trim())
        };
        if !good {
            wrong.push(format!("{}\n    want {w}\n    got  {}: {}", c.assert, if c.pass { "pass" } else { "fail" }, c.reason));
        }
    }
    let mut want: Vec<String> = take("finding")
        .iter()
        .map(|f| f.split_once(' ').map_or(f.clone(), |(c, p)| format!("{c} {}", place(&files, p.trim()))))
        .collect();
    let at = |f: &net_core::Finding| if f.line > 0 { format!(" {}:{}", f.file, f.line) } else { String::new() };
    let mut got: Vec<String> = report.findings.iter().map(|f| format!("{}{}", f.code, at(f))).collect();
    want.sort();
    got.sort();
    if got != want {
        let all: Vec<_> = report.findings.iter().map(|f| f.message.as_str()).collect();
        wrong.push(format!("findings\n    want {want:?}\n    got  {got:?}\n    {all:#?}"));
    }
    for t in take("trace") {
        let (p, r) = t.split_once(" = ").ok_or("trace needs =")?;
        let got = net_verify::trace(&net, &packet(p))?;
        let l: Vec<String> = got.ends.iter().map(|e| e.result.clone()).collect();
        if !l.iter().any(|e| e.contains(r)) {
            wrong.push(format!("trace {p}\n    want {r}\n    got  {l:?}"));
        }
    }
    if !by.is_empty() {
        wrong.push(format!("not understood: {by:?}"));
    }
    if wrong.is_empty() { Ok(()) } else { Err(wrong.join("\n  ")) }
}

#[test]
fn fixtures() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures");
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|f| f.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "txt"))
        .collect();
    names.sort();
    let mut bad = 0;
    for p in &names {
        let text = std::fs::read_to_string(p).unwrap();
        if let Err(e) = run(&text) {
            bad += 1;
            println!("{}:\n  {e}\n", p.file_stem().unwrap().to_string_lossy());
        }
    }
    assert!(names.len() >= 50, "only {} fixtures", names.len());
    assert_eq!(bad, 0, "{bad} of {} fixtures are wrong", names.len());
}
