//! What a server remembers: a configuration is sent and read once, and then goes by its id.

use crate::{Texts, load_texts, parse_texts, read};
use net_core::Network;
use net_verify::{Diff, Options, Report, Trace, check, diff, traces};
use serde::Serialize;
use std::cell::OnceCell;
use std::rc::Rc;

/// Older ones are forgotten.
const KEEP: usize = 24;

pub struct Held {
    id: usize,
    texts: Texts,
    pub net: Network,
    report: OnceCell<Report>,
}

impl Held {
    pub fn report(&self) -> &Report {
        self.report.get_or_init(|| check(&self.net, Options::default()))
    }
}

#[derive(Default)]
pub struct Session {
    held: Vec<Rc<Held>>,
    last: usize,
}

#[derive(Serialize)]
struct Whole<'a> {
    id: String,
    #[serde(flatten)]
    report: &'a Report,
}

/// What a change does. What was right before and still is, is not said again.
#[derive(Serialize)]
struct Try {
    id: String,
    base: String,
    passed: usize,
    failed: usize,
    /// Only those that fail.
    asserts: Vec<net_verify::Check>,
    #[serde(flatten)]
    diff: Diff,
}

#[derive(Serialize)]
struct Packets {
    id: String,
    traces: Vec<Trace>,
}

fn value(v: impl Serialize) -> Result<serde_json::Value, String> {
    serde_json::to_value(v).map_err(|e| e.to_string())
}

impl Session {
    pub fn get(&self, id: usize) -> Result<Rc<Held>, String> {
        let h = self.held.iter().find(|h| h.id == id);
        h.cloned().ok_or_else(|| format!("there is no configuration @{id} here (any more): send its text or paths again"))
    }

    fn keep(&mut self, net: Network, texts: Texts) -> usize {
        // The same again, for example a file that has not changed.
        if let Some(i) = self.held.iter().position(|h| h.texts == texts) {
            let h = self.held.remove(i);
            let id = h.id;
            self.held.push(h);
            return id;
        }
        if self.held.len() >= KEEP {
            self.held.remove(0);
        }
        self.last += 1;
        self.held.push(Rc::new(Held { id: self.last, texts, net, report: OnceCell::new() }));
        self.last
    }

    /// Text, paths or an id. Text has line breaks or spaces that no list of paths has; a path names a file.
    pub fn open(&mut self, s: &str) -> Result<usize, String> {
        let s = s.trim();
        if let Some(id) = s.strip_prefix('@').and_then(|n| n.parse().ok()) {
            return self.get(id).map(|h| h.id);
        }
        let paths: Vec<String> = s.split(',').map(|p| p.trim().to_string()).filter(|p| !p.is_empty()).collect();
        let (net, texts) = if !s.contains('\n') && !paths.is_empty() && paths.iter().all(|p| std::path::Path::new(p).is_file()) {
            load_texts(&paths)?
        } else if !s.contains('\n') && !s.contains(' ') {
            return Err(format!("there is no file `{s}`"));
        } else {
            parse_texts(vec![(String::new(), s.into())], &read)?
        };
        Ok(self.keep(net, texts))
    }

    pub fn verify(&mut self, config: &str, change: &str, packets: &str) -> Result<serde_json::Value, String> {
        let id = self.open(config)?;
        let base = self.get(id)?;
        if change.trim().is_empty() {
            return self.look(&base, packets);
        }
        let tries: Vec<&str> =
            change.split("\n===").map(|t| t.trim_start_matches('=').trim_start_matches(['\r', '\n'])).collect();
        if let [one] = tries[..] {
            return self.attempt(&base, one, packets);
        }
        let all: Vec<serde_json::Value> = tries
            .into_iter()
            .map(|t| self.attempt(&base, t, packets).unwrap_or_else(|e| serde_json::json!({ "error": e })))
            .collect();
        Ok(serde_json::json!({ "tries": all }))
    }

    fn look(&self, h: &Held, packets: &str) -> Result<serde_json::Value, String> {
        let id = format!("@{}", h.id);
        if packets.trim().is_empty() {
            value(Whole { id, report: h.report() })
        } else {
            value(Packets { id, traces: traces(&h.net, packets)? })
        }
    }

    fn attempt(&mut self, base: &Held, change: &str, packets: &str) -> Result<serde_json::Value, String> {
        let texts = patch(&base.texts, change)?;
        let (net, texts) = parse_texts(texts.files, &|n: &str| {
            // A file that only the new text names comes from the disk.
            texts.named.iter().find(|f| f.0 == n).map_or_else(|| read(n), |f| Ok(f.1.clone()))
        })?;
        let id = self.keep(net, texts);
        let new = self.get(id)?;
        if !packets.trim().is_empty() {
            return self.look(&new, packets);
        }
        let mut diff = diff(&base.net, &new.net);
        if let Some(r) = diff.after.take() {
            let _ = new.report.set(r);
        }
        let r = new.report();
        value(Try {
            id: format!("@{id}"),
            base: format!("@{}", base.id),
            passed: r.passed,
            failed: r.failed,
            asserts: r.asserts.iter().filter(|a| !a.pass).cloned().collect(),
            diff,
        })
    }
}

/// Puts a patch without line numbers into the one place of the one file where it fits.
fn patch(texts: &Texts, change: &str) -> Result<Texts, String> {
    let mut out = texts.clone();
    let mut parts: Vec<Vec<&str>> = vec![vec![]];
    for l in change.lines() {
        if l.trim().is_empty() || l.starts_with("@@") {
            parts.push(vec![]);
        } else if !l.starts_with(['+', '-', ' ']) {
            return Err(format!("`{l}` must begin with -, + or a space, like a line of a patch"));
        } else if let Some(p) = parts.last_mut() {
            p.push(l);
        }
    }
    parts.retain(|p| !p.is_empty());
    if parts.is_empty() {
        return Err("there is no line to take out or put in".into());
    }
    for p in parts {
        let side = |no: char| -> Vec<&str> { p.iter().filter(|l| !l.starts_with(no)).map(|l| l[1..].trim_end()).collect() };
        let (old, new) = (side('+'), side('-'));
        let mut all: Vec<&mut (String, String)> = out.files.iter_mut().chain(&mut out.named).collect();
        if old.is_empty() {
            // Nothing says where: at the end, which only one file has.
            let [f] = &mut all[..] else {
                return Err(format!("say after which line to put `{}`, with a space before that line", new[0]));
            };
            f.1 = format!("{}\n{}\n", f.1.trim_end(), new.join("\n"));
            continue;
        }
        let mut found = vec![];
        for (n, f) in all.iter().enumerate() {
            let lines: Vec<&str> = f.1.lines().map(str::trim_end).collect();
            // How far a line is moved in does not matter.
            let same = |w: &[&str]| w.iter().zip(&old).all(|(a, b)| a.trim_start() == b.trim_start());
            found.extend(lines.windows(old.len()).enumerate().filter(|w| same(w.1)).map(|w| (n, w.0)));
        }
        let [(n, at)] = found[..] else {
            return Err(match found.len() {
                0 => format!("`{}` is not in the configuration", old.join("\n")),
                k => format!("`{}` is there {k} times: add a line before or after it, with a space in front", old.join("\n")),
            });
        };
        let mut lines: Vec<&str> = all[n].1.lines().collect();
        lines.splice(at..at + old.len(), new);
        all[n].1 = lines.join("\n") + "\n";
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to(change: &str) -> Result<String, String> {
        let t = Texts { files: vec![(String::new(), "a\n  b\nc\na\nd".into())], named: vec![] };
        patch(&t, change).map(|t| t.files[0].1.clone())
    }

    #[test]
    fn patches_fit_in_one_place() {
        assert_eq!(to("-b\n+x\n+y").unwrap(), "a\nx\ny\nc\na\nd\n");
        assert_eq!(to(" c\n-a").unwrap(), "a\n  b\nc\nd\n");
        assert_eq!(to(" c\n+x\n a\n\n-d").unwrap(), "a\n  b\nc\nx\na\n");
        assert_eq!(to("+e").unwrap(), "a\n  b\nc\na\nd\ne\n");
        assert!(to("-a").unwrap_err().contains("2 times"));
        assert!(to("-z").unwrap_err().contains("not in"));
        assert!(to("z").unwrap_err().contains("must begin"));
        assert!(to("").is_err());
    }
}
