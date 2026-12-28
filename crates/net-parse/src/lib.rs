//! Turns configuration files into a [`Network`].
#![forbid(unsafe_code)]

mod aws;
mod cluster;
mod iptables;
mod k8s;
mod netpipe;
mod nft;
mod yaml;

use net_core::*;

pub const SPEC: &str = include_str!("spec.txt");

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseError {
    pub file: String,
    pub line: u32,
    pub message: String,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match (self.file.is_empty(), self.line) {
            (true, l) => write!(f, "line {l}: {}", self.message),
            (false, 0) => write!(f, "{}: {}", self.file, self.message),
            (false, l) => write!(f, "{}:{l}: {}", self.file, self.message),
        }
    }
}

pub(crate) fn err(file: &str, line: u32, message: impl Into<String>) -> ParseError {
    ParseError { file: file.into(), line, message: message.into() }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    NetPipe,
    Iptables,
    Nftables,
    Kubernetes,
    Terraform,
}

/// Tells the format from the text; the file name is not needed.
pub fn detect(text: &str) -> Format {
    let t = text.trim_start_matches('\u{feff}').trim_start();
    if let Some(rest) = t.strip_prefix('{') {
        // YAML can begin like this too, but without quotes around its keys.
        let bare = rest.trim_start().starts_with(|c: char| c.is_alphabetic());
        let kube = bare || t.contains("\"apiVersion\"") && !t.contains("\"terraform_version\"");
        return if kube { Format::Kubernetes } else { Format::Terraform };
    }
    let lines = || t.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#'));
    if lines().any(|l| l.starts_with("apiVersion:")) {
        return Format::Kubernetes;
    }
    match lines().next() {
        Some(l) if l.starts_with('*') => Format::Iptables,
        Some(l) if l.starts_with("-A ") || l.starts_with("-P ") || l.starts_with("-N ") || l.starts_with("iptables ") => {
            Format::Iptables
        }
        Some(l) if l.starts_with("table ") || l.starts_with("flush ruleset") || l.starts_with("add table") => Format::Nftables,
        _ => Format::NetPipe,
    }
}

/// Reads files that the net-pipe text refers to.
pub type Loader<'a> = &'a dyn Fn(&str) -> Result<String, String>;

/// Reads one or more files into one network. net-pipe files come last, so they can name what the others define.
pub fn parse(files: &[(String, String)], load: Loader) -> Result<Network, Vec<ParseError>> {
    let mut net = Network::default();
    let mut errors = vec![];
    let mut pipes = vec![];
    let mut kube = vec![];
    for (name, text) in files {
        let text = text.trim_start_matches('\u{feff}');
        let r = match detect(text) {
            Format::NetPipe => {
                pipes.push((name.as_str(), text));
                Ok(())
            }
            Format::Iptables => alone(&mut net, name, |net, n| iptables::parse(net, n, name, text)),
            Format::Nftables => alone(&mut net, name, |net, n| nft::parse(net, n, name, text)),
            Format::Kubernetes => {
                kube.push((name.as_str(), text));
                Ok(())
            }
            Format::Terraform => aws::parse(&mut net, name, text),
        };
        if let Err(e) = r {
            errors.extend(e);
        }
    }
    // Policies and the workloads they select are often in different files.
    if !kube.is_empty()
        && let Err(e) = k8s::parse(&mut net, &kube)
    {
        errors.extend(e);
    }
    if let Err(e) = netpipe::parse(&mut net, &pipes, load) {
        errors.extend(e);
    }
    if errors.is_empty() { Ok(net) } else { Err(errors) }
}

/// One text, with no other files to refer to.
pub fn parse_text(text: &str) -> Result<Network, Vec<ParseError>> {
    parse(&[(String::new(), text.into())], &|f| Err(format!("cannot read {f} from here")))
}

/// A rule file without a network around it: put it on a box of its own.
fn alone(
    net: &mut Network,
    file: &str,
    f: impl FnOnce(&mut Network, usize) -> Result<(), Vec<ParseError>>,
) -> Result<(), Vec<ParseError>> {
    let stem = file.rsplit(['/', '\\']).next().unwrap_or("").split('.').next().unwrap_or("");
    let mut name = if stem.is_empty() { "box".to_string() } else { stem.to_string() };
    while net.node(&name).is_some() {
        name.push('_');
    }
    let mut node = Node::new(name, Kind::Router);
    node.synthetic = true;
    net.nodes.push(node);
    let n = net.nodes.len() - 1;
    f(net, n)
}

/// Reports a jump to a chain that does not exist.
pub(crate) fn check_jumps(net: &Network, from: usize, file: &str) -> Vec<ParseError> {
    let mut out = vec![];
    for c in &net.chains[from..] {
        for r in &c.rules {
            if let Action::Jump(t) | Action::Goto(t) = &r.action
                && net.chain(&c.scope, t).is_none()
            {
                out.push(err(file, r.line, format!("`{}` jumps to {t}, which does not exist", r.text)));
            }
        }
    }
    out
}
