//! Findings for the places where a reviewer reads them: notes on the lines of a pull request, and SARIF.

use net_core::Level;
use net_verify::Report;
use serde_json::{Value, json};

struct Note<'a> {
    code: &'a str,
    level: Level,
    file: String,
    line: u32,
    text: String,
}

/// Assertions that do not hold, and findings. One without a file is about the only file there is.
fn notes<'a>(r: &'a Report, only: &str) -> Vec<Note<'a>> {
    let with = |what: String, fix: &str| if fix.is_empty() { what } else { format!("{what}. Fix: {fix}") };
    let file = |f: &str| if f.is_empty() { only } else { f }.replace('\\', "/");
    let a = r.asserts.iter().filter(|c| !c.pass).map(|c| Note {
        code: "assertion",
        level: Level::Error,
        file: file(&c.file),
        line: c.line,
        text: with(format!("{}: {}", c.assert, c.reason), &c.fix),
    });
    let f = r.findings.iter().map(|f| Note {
        code: f.code,
        level: f.level,
        file: file(&f.file),
        line: f.line,
        text: with(f.message.clone(), &f.fix),
    });
    a.chain(f).collect()
}

/// Lines that GitHub Actions turns into notes on the changed files.
pub fn annotations(r: &Report, only: &str) -> String {
    let safe = |s: &str| s.replace('%', "%25").replace('\r', "%0D").replace('\n', "%0A");
    let mut o = String::new();
    for n in notes(r, only) {
        let level = match n.level {
            Level::Error => "error",
            Level::Warning => "warning",
            Level::Info => "notice",
        };
        let file = safe(&n.file).replace(':', "%3A").replace(',', "%2C");
        let line = if n.line > 0 { format!(",line={}", n.line) } else { String::new() };
        o += &format!("::{level} file={file}{line},title=netoracle {}::{}\n", n.code, safe(&n.text));
    }
    o
}

/// SARIF 2.1.0, which GitHub code scanning and many editors read.
pub fn sarif(r: &Report, only: &str) -> String {
    let notes = notes(r, only);
    let mut rules: Vec<&str> = notes.iter().map(|n| n.code).collect();
    rules.sort_unstable();
    rules.dedup();
    let results: Vec<Value> = notes
        .iter()
        .map(|n| {
            let level = match n.level {
                Level::Error => "error",
                Level::Warning => "warning",
                Level::Info => "note",
            };
            let mut at = json!({ "artifactLocation": { "uri": uri(&n.file) } });
            if n.line > 0 {
                at["region"] = json!({ "startLine": n.line });
            }
            json!({
                "ruleId": n.code, "level": level, "message": { "text": n.text },
                "locations": [{ "physicalLocation": at }]
            })
        })
        .collect();
    let rules: Vec<Value> = rules.iter().map(|r| json!({ "id": r })).collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "netoracle", "version": env!("CARGO_PKG_VERSION"),
                "informationUri": "https://github.com/GamerDubz/netoracle", "rules": rules
            } },
            "results": results
        }]
    })
    .to_string()
        + "\n"
}

fn uri(name: &str) -> String {
    let mut o = String::new();
    for b in name.bytes() {
        match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'/' | b'.' | b'_' | b'-' | b'~' => o.push(b as char),
            _ => o += &format!("%{b:02X}"),
        }
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notes_are_on_their_lines() {
        let t = "host a 10.0.0.1/24\nhost b 10.0.0.2/24\nassert a -> b blocked\n";
        let net = net_parse::parse(&[("nets\\a,b.net".into(), t.into())], &|_| Err(String::new())).unwrap();
        let r = net_verify::check(&net, Default::default());
        let o = annotations(&r, "");
        assert!(o.starts_with("::error file=nets/a%2Cb.net,line=3,title=netoracle assertion::a -> b blocked: a can send"), "{o}");
        let s: Value = serde_json::from_str(&sarif(&r, "")).unwrap();
        let l = &s["runs"][0]["results"][0]["locations"][0]["physicalLocation"];
        assert_eq!((l["artifactLocation"]["uri"].as_str(), l["region"]["startLine"].as_i64()), (Some("nets/a%2Cb.net"), Some(3)));
    }
}
