//! The command line.
#![forbid(unsafe_code)]

mod http;
mod mcp;
mod report;
mod rpc;
mod session;

use net_core::{Level, Network};
use net_verify::{Diff, Options, Report, check, diff};
use std::fmt::Write as _;
use std::process::ExitCode;

const HELP: &str = "\
netoracle checks routing, firewall and cloud network configurations without running them.

  netoracle eval FILE...              check assertions and look for mistakes
  netoracle diff OLD NEW              which packets a change newly allows or blocks
  netoracle trace FILE... --packet \"tcp 10.0.1.5 10.0.2.9 443\"      or @FILE with one packet in each line
  netoracle render FILE... -o OUT     draw it, as .svg or .png; two files with --diff draw the change
  netoracle spec                      the net-pipe language and the JSON output
  netoracle mcp                       serve AI agents over standard input and output
  netoracle serve [ADDRESS]           the web page, on this computer (127.0.0.1:8094)

FILE is net-pipe text, iptables-save, nft list ruleset, Kubernetes, Cilium or Calico YAML,
or terraform show -json; - is standard input.
In diff, several files for one side are joined with commas.

  --strict      exit with code 3 when something is wrong
  --json        one JSON object instead of text
  --format F    of eval: text, json, github (notes on the lines of a pull request) or sarif
  -o FILE       write to a file

Exit codes: 0 done, 2 the input could not be read, 3 --strict and something is wrong.";

fn main() -> ExitCode {
    let mut a = pico_args::Arguments::from_env();
    if a.contains(["-V", "--version"]) {
        println!("netoracle {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    let help = a.contains(["-h", "--help"]);
    let cmd = a.subcommand().ok().flatten();
    if help || cmd.is_none() {
        println!("{HELP}");
        return if help { ExitCode::SUCCESS } else { ExitCode::from(2) };
    }
    match run(cmd.as_deref().unwrap_or(""), a) {
        Ok(c) => ExitCode::from(c),
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(2)
        }
    }
}

pub fn read(path: &str) -> Result<String, String> {
    if path == "-" {
        return std::io::read_to_string(std::io::stdin()).map_err(|e| format!("cannot read standard input: {e}"));
    }
    let b = std::fs::read(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    // PowerShell writes UTF-16 when output is redirected.
    let wide = |f: fn([u8; 2]) -> u16| String::from_utf16_lossy(&b[2..].as_chunks().0.iter().map(|c| f(*c)).collect::<Vec<_>>());
    Ok(match b.get(..2) {
        Some([0xff, 0xfe]) => wide(u16::from_le_bytes),
        Some([0xfe, 0xff]) => wide(u16::from_be_bytes),
        _ => String::from_utf8_lossy(&b).into_owned(),
    })
}

/// What a network was read from.
#[derive(Clone, PartialEq)]
pub struct Texts {
    pub files: Vec<(String, String)>,
    /// Files that a net-pipe text names, under the names that it uses.
    pub named: Vec<(String, String)>,
}

/// Reads files; a file that another one names is looked for next to it.
pub fn load_texts(paths: &[String]) -> Result<(Network, Texts), String> {
    let files = paths.iter().map(|p| Ok((p.clone(), read(p)?))).collect::<Result<Vec<_>, String>>()?;
    let dirs: Vec<std::path::PathBuf> = paths.iter().filter_map(|p| std::path::Path::new(p).parent().map(Into::into)).collect();
    parse_texts(files, &|name: &str| {
        let near = dirs.iter().map(|d| d.join(name)).find(|p| p.is_file());
        read(&near.map_or(name.to_string(), |p| p.to_string_lossy().into_owned()))
    })
}

pub fn parse_texts(files: Vec<(String, String)>, find: net_parse::Loader) -> Result<(Network, Texts), String> {
    let named = std::cell::RefCell::new(vec![]);
    let net = net_parse::parse(&files, &|n: &str| {
        let t = find(n)?;
        let one = (n.to_string(), t.clone());
        if !named.borrow().contains(&one) {
            named.borrow_mut().push(one);
        }
        Ok(t)
    })
    .map_err(|l| l.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("\n"))?;
    Ok((net, Texts { files, named: named.into_inner() }))
}

fn load(paths: &[String]) -> Result<Network, String> {
    load_texts(paths).map(|n| n.0)
}

/// The ending of the name says which kind of picture.
pub fn write_picture(f: &str, scene: &net_render::Scene) -> Result<(), String> {
    let b = match f.rsplit_once('.').map(|x| x.1.to_lowercase()).as_deref() {
        Some("svg") => scene.svg().into_bytes(),
        #[cfg(feature = "png")]
        Some("png") => scene.png()?,
        _ => {
            return Err(format!(
                "cannot write {f}: the name must end in .svg{}",
                if cfg!(feature = "png") { " or .png" } else { "" }
            ));
        }
    };
    std::fs::write(f, b).map_err(|e| format!("cannot write {f}: {e}"))
}

fn run(cmd: &str, mut a: pico_args::Arguments) -> Result<u8, String> {
    let strict = a.contains("--strict");
    let mut json = a.contains("--json");
    let format: Option<String> = a.opt_value_from_str("--format").map_err(|e| e.to_string())?;
    match format.as_deref() {
        None | Some("text") => {}
        Some("json") => json = true,
        Some("github" | "sarif") if cmd == "eval" => {}
        Some(f @ ("github" | "sarif")) => return Err(format!("--format {f} goes with eval")),
        Some(f) => return Err(format!("--format {f} is not text, json, github or sarif")),
    }
    let is_diff = a.contains("--diff") || cmd == "diff";
    let out: Option<String> = a.opt_value_from_str(["-o", "--out"]).map_err(|e| e.to_string())?;
    let packet: Option<String> = a.opt_value_from_str("--packet").map_err(|e| e.to_string())?;
    let mut rest = vec![];
    for x in a.finish() {
        let x = x.into_string().map_err(|_| "an argument is not text")?;
        if x.starts_with('-') && x != "-" {
            return Err(format!("unknown option {x}; see netoracle --help"));
        }
        rest.push(x);
    }
    let some = |rest: &[String]| if rest.is_empty() { Err("which file?".to_string()) } else { load(rest) };
    let two = |rest: &[String]| -> Result<(Network, Network), String> {
        let [old, new] = rest else { return Err("give two files: the old configuration and the new one".into()) };
        let l = |s: &String| load(&s.split(',').map(String::from).collect::<Vec<_>>());
        Ok((l(old)?, l(new)?))
    };
    let emit = |text: String| match &out {
        Some(f) => std::fs::write(f, text).map_err(|e| format!("cannot write {f}: {e}")),
        None => {
            use std::io::Write;
            // A reader that closes early, such as `head`, is not an error.
            let _ = std::io::stdout().write_all(text.as_bytes());
            Ok(())
        }
    };
    let line = |v: serde_json::Result<String>| v.map(|s| s + "\n").map_err(|e| e.to_string());
    match cmd {
        "spec" => {
            emit(net_parse::SPEC.into())?;
            Ok(0)
        }
        "render" => {
            let (scene, ok) = if is_diff {
                let (old, new) = two(&rest)?;
                let d = diff(&old, &new);
                (net_render::changes(&new, &d), d.ok)
            } else {
                let net = some(&rest)?;
                let r = check(&net, Options::default());
                (net_render::report(&net, &r), r.ok)
            };
            match &out {
                Some(f) => write_picture(f, &scene)?,
                None => emit(scene.svg())?,
            }
            Ok(if strict && !ok { 3 } else { 0 })
        }
        "eval" => {
            let net = some(&rest)?;
            let r = check(&net, Options::default());
            let only = if rest.len() == 1 { rest[0].as_str() } else { "" };
            emit(match format.as_deref() {
                Some("github") => report::annotations(&r, only),
                Some("sarif") => report::sarif(&r, only),
                _ if json => line(serde_json::to_string(&r))?,
                _ => report_text(&r),
            })?;
            Ok(if strict && !r.ok { 3 } else { 0 })
        }
        "diff" => {
            let (old, new) = two(&rest)?;
            let d = diff(&old, &new);
            emit(if json { line(serde_json::to_string(&d))? } else { diff_text(&d) })?;
            Ok(if strict && !d.ok { 3 } else { 0 })
        }
        "trace" => {
            let net = some(&rest)?;
            let p = packet.ok_or("which packet? --packet \"tcp 10.0.1.5 10.0.2.9 443\"")?;
            // A list of packets lies in a file, one in a line.
            let many = p.strip_prefix('@').map(read).transpose()?;
            let l = net_verify::traces(&net, many.as_deref().unwrap_or(&p))?;
            emit(match (&l[..], json) {
                ([t], true) if many.is_none() => line(serde_json::to_string(t))?,
                (_, true) => line(serde_json::to_string(&l))?,
                _ => l.iter().map(trace_text).collect::<Vec<_>>().join("\n"),
            })?;
            Ok(if strict && l.iter().flat_map(|t| &t.ends).any(|e| !e.delivered) { 3 } else { 0 })
        }
        "serve" => {
            let at = rest.first().map_or("127.0.0.1:8094", |s| s);
            http::serve(at).map_err(|e| format!("cannot serve on {at}: {e}"))?;
            Ok(0)
        }
        "mcp" => mcp::serve().map(|()| 0),
        x => Err(format!("unknown command {x}; see netoracle --help")),
    }
}

fn report_text(r: &Report) -> String {
    let mut o = String::new();
    for c in &r.asserts {
        let _ = writeln!(
            o,
            "{}  {}",
            if c.pass {
                "pass"
            } else if c.unknown.is_some() {
                "????"
            } else {
                "FAIL"
            },
            c.assert
        );
        let _ = writeln!(o, "      {}", c.reason);
        if !c.pass {
            if !c.path.is_empty() {
                let _ = writeln!(o, "      way: {}", c.path.join(" -> "));
            }
            if let Some(p) = &c.packet {
                let _ = writeln!(o, "      packet: {p}");
            }
            if !c.fix.is_empty() {
                let _ = writeln!(o, "      fix: {}", c.fix);
            }
        }
    }
    findings_text(&mut o, &r.findings);
    let errors = r.findings.iter().filter(|f| f.level == Level::Error).count();
    let warnings = r.findings.iter().filter(|f| f.level == Level::Warning).count();
    let n = |k: usize, w: &str| format!("{k} {w}{}", if k == 1 { "" } else { "s" });
    let open = if r.unknown > 0 { format!(", {} cannot be known", r.unknown) } else { String::new() };
    let _ = writeln!(
        o,
        "{} hold, {} fail{open}; {}, {}",
        n(r.passed, "assertion"),
        r.failed - r.unknown,
        n(errors, "error"),
        n(warnings, "warning")
    );
    o
}

fn findings_text(o: &mut String, l: &[net_core::Finding]) {
    for f in l {
        let level = match f.level {
            Level::Error => "ERROR",
            Level::Warning => "warn ",
            Level::Info => "info ",
        };
        let place = match (f.file.is_empty(), f.line) {
            (true, 0) => String::new(),
            (true, l) => format!("line {l}: "),
            (false, 0) => format!("{}: ", f.file),
            (false, l) => format!("{}:{l}: ", f.file),
        };
        let _ = writeln!(o, "{level} {place}{} [{}]", f.message, f.code);
        if !f.fix.is_empty() {
            let _ = writeln!(o, "      fix: {}", f.fix);
        }
    }
}

fn diff_text(d: &Diff) -> String {
    let mut o = String::new();
    for (title, l) in [("newly allowed", &d.newly_allowed), ("newly blocked", &d.newly_blocked)] {
        let _ = writeln!(o, "{title}: {}", if l.is_empty() { "nothing" } else { "" });
        for c in l {
            let _ = writeln!(
                o,
                "  {}{} -> {}  {}  ({} -> {})",
                if c.outside { "! " } else { "  " },
                c.from,
                c.to,
                c.service,
                c.src,
                c.dst
            );
            if let Some(r) = &c.rule {
                let _ =
                    writeln!(o, "      by {}{}", r.rule, if r.line > 0 { format!(" (line {})", r.line) } else { String::new() });
            }
        }
    }
    for a in &d.broken {
        let _ = writeln!(o, "no longer holds: {a}");
    }
    for a in &d.fixed {
        let _ = writeln!(o, "holds now: {a}");
    }
    findings_text(&mut o, &d.new_findings);
    if d.truncated {
        o += "there are more changes than are listed\n";
    }
    o += if d.ok {
        "nothing new gets in from outside and nothing broke\n"
    } else {
        "this change needs a look before it goes out\n"
    };
    o
}

fn trace_text(t: &net_verify::Trace) -> String {
    let mut o = format!("{} from {}\n", t.packet, t.from);
    for (i, e) in t.ends.iter().enumerate() {
        if t.ends.len() > 1 {
            let _ = writeln!(o, "way {}", i + 1);
        }
        for h in &e.hops {
            let ports = match (h.iif.as_str(), h.oif.as_str()) {
                ("", "") => String::new(),
                (a, "") => format!(" in {a}"),
                ("", b) => format!(" out {b}"),
                (a, b) => format!(" in {a} out {b}"),
            };
            let _ = writeln!(o, "  {}{ports}: {}", h.node, h.packet);
            for r in &h.rules {
                let _ = writeln!(o, "      {}{}", r.rule, if r.line > 0 { format!(" (line {})", r.line) } else { String::new() });
            }
        }
        let _ = writeln!(o, "  = {}", e.result);
    }
    o
}
