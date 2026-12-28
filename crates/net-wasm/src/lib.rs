//! netoracle for browsers and Node: text in, JSON and SVG out.
//!
//! Files come as a JSON object of names and texts, or as one text. Errors are JavaScript exceptions with the same
//! message as the command line gives.
// wasm-bindgen writes unsafe code for the boundary, so this crate alone cannot forbid it.
#![deny(unsafe_op_in_unsafe_fn)]

use net_core::Network;
use net_verify::{Options, check};
use wasm_bindgen::prelude::*;

fn load(input: &str) -> Result<Network, String> {
    let files: Vec<(String, String)> = match serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(input) {
        // A terraform plan is an object too, but its values are not all texts.
        Ok(m) if !m.is_empty() && m.values().all(|v| v.is_string()) => {
            m.into_iter().map(|(k, v)| (k, v.as_str().unwrap_or_default().to_string())).collect()
        }
        _ => vec![(String::new(), input.into())],
    };
    // Files that a net-pipe text pulls in by name are not read on their own.
    let named = |n: &str| {
        files.iter().any(|(f, t)| {
            f != n
                && t.lines()
                    .any(|l| l.trim_start_matches(|c| c != '|').trim_start_matches('|').split_whitespace().last() == Some(n))
        })
    };
    let main: Vec<_> = files.iter().filter(|(n, _)| n.is_empty() || !named(n)).cloned().collect();
    let find = |n: &str| files.iter().find(|f| f.0 == n).map(|f| f.1.clone()).ok_or_else(|| format!("there is no file {n}"));
    net_parse::parse(&main, &find).map_err(|l| l.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("\n"))
}

fn json(v: &impl serde::Serialize) -> Result<String, String> {
    serde_json::to_string(v).map_err(|e| e.to_string())
}

/// The language and the results, in short.
#[wasm_bindgen]
pub fn spec() -> String {
    net_parse::SPEC.into()
}

/// The version of the program.
#[wasm_bindgen]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").into()
}

/// The same JSON as `netoracle eval --json`.
#[wasm_bindgen]
pub fn verify(input: &str) -> Result<String, String> {
    json(&check(&load(input)?, Options::default()))
}

/// The same JSON as `netoracle diff --json`.
#[wasm_bindgen]
pub fn diff(old: &str, new: &str) -> Result<String, String> {
    json(&net_verify::diff(&load(old)?, &load(new)?))
}

/// The same JSON as `netoracle trace --json` with a list of packets, one in each line.
#[wasm_bindgen]
pub fn trace(input: &str, packets: &str) -> Result<String, String> {
    json(&net_verify::traces(&load(input)?, packets)?)
}

/// An SVG picture; with `old`, of what changed since then. `list` adds the title and the results.
#[wasm_bindgen]
pub fn render(input: &str, old: Option<String>, list: bool) -> Result<String, String> {
    let net = load(input)?;
    let scene = match old {
        Some(o) => net_render::changes(&net, &net_verify::diff(&load(&o)?, &net)),
        None => net_render::report(&net, &check(&net, Options::default())),
    };
    Ok(if list { scene } else { scene.only_network() }.svg())
}
