//! The same functions as tools for AI agents.

use crate::rpc::{Content, Tool};
use net_verify::{Options, check, diff};
use serde_json::Value;

const TOOLS: &[Tool] = &[
    Tool {
        name: "spec",
        about: "How to write net-pipe, the network language, and what the results mean. Read this first.",
        args: &[],
    },
    Tool {
        name: "verify",
        about: "Prove or refute the assertions in a network configuration, and find shadowed rules, exposures, loops and black holes. Reads net-pipe, iptables-save, nftables, Kubernetes YAML and terraform show -json.",
        args: &[("config", "Configuration text, or file paths separated by commas", true)],
    },
    Tool {
        name: "diff",
        about: "Which packets a change newly allows or blocks, and which assertions it breaks. Use it before applying a change; keep the old configuration when ok is false.",
        args: &[("old", "Text or paths of the configuration in use", true), ("new", "Text or paths of the changed one", true)],
    },
    Tool {
        name: "render",
        about: "Draw the network: green allowed, red exposed, amber blocked.",
        args: &[
            ("config", "Text or paths", true),
            ("old", "Draw what changed since this one", false),
            ("out", "Write to this .svg or .png file instead of returning a picture", false),
        ],
    },
];

/// Text has line breaks or spaces that no list of paths has; a path names a file.
fn config(s: &str) -> Result<net_core::Network, String> {
    let s = s.trim();
    let paths: Vec<String> = s.split(',').map(|p| p.trim().to_string()).filter(|p| !p.is_empty()).collect();
    if !s.contains('\n') && !paths.is_empty() && paths.iter().all(|p| std::path::Path::new(p).is_file()) {
        return crate::load(&paths);
    }
    if !s.contains('\n') && !s.contains(' ') {
        return Err(format!("there is no file `{s}`"));
    }
    net_parse::parse(&[(String::new(), s.into())], &crate::read)
        .map_err(|l| l.iter().map(|e| e.to_string()).collect::<Vec<_>>().join("\n"))
}

fn json(v: &impl serde::Serialize) -> Result<Content, String> {
    serde_json::to_string(v).map(Content::Text).map_err(|e| e.to_string())
}

fn render(a: &Value) -> Result<Content, String> {
    let net = config(a["config"].as_str().unwrap_or(""))?;
    let scene = match a["old"].as_str() {
        Some(old) => net_render::changes(&net, &diff(&config(old)?, &net)),
        None => net_render::report(&net, &check(&net, Options::default())),
    };
    if let Some(f) = a["out"].as_str() {
        // Only pictures, so that nothing else can be overwritten by mistake.
        crate::write_picture(f, &scene)?;
        return Ok(Content::Text(format!("wrote {f}")));
    }
    #[cfg(feature = "png")]
    return Ok(Content::Png(scene.png()?));
    #[cfg(not(feature = "png"))]
    return Ok(Content::Text(scene.svg()));
}

pub fn serve() -> Result<(), String> {
    crate::rpc::serve("netoracle", TOOLS, &|name, a| {
        let arg = |k: &str| a[k].as_str().unwrap_or("");
        match name {
            "spec" => Ok(Content::Text(net_parse::SPEC.into())),
            "verify" => json(&check(&config(arg("config"))?, Options::default())),
            "diff" => json(&diff(&config(arg("old"))?, &config(arg("new"))?)),
            _ => render(a),
        }
    })
}
