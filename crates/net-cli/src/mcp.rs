//! The same functions as tools for AI agents.

use crate::rpc::{Content, Tool};
use crate::session::Session;
use net_verify::diff;
use serde_json::Value;

const TOOLS: &[Tool] = &[
    Tool {
        name: "spec",
        about: "How to write net-pipe, the network language, and what the results mean. Read this first.",
        args: &[],
    },
    Tool {
        name: "verify",
        about: "Prove or refute the assertions in a network configuration, and find shadowed rules, exposures, loops and black holes. Reads net-pipe, iptables-save, nftables, Kubernetes, Cilium and Calico YAML and terraform show -json.",
        args: &[
            ("config", "Configuration text, or file paths separated by commas, or the id of an earlier result, such as @1", true),
            (
                "change",
                "Try a change without sending or writing it all: -lines to take out and +lines to put in, like a patch, with ` ` lines around them if needed. Separate changes to compare with a line ===. Each returns an id and its diff",
                false,
            ),
            ("packets", "Only follow these packets, one per line: tcp SOURCE DESTINATION PORT", false),
        ],
    },
    Tool {
        name: "diff",
        about: "Which packets a change newly allows or blocks, and which assertions it breaks. Use it before applying a change; keep the old configuration when ok is false.",
        args: &[("old", "Text, paths or id of the configuration in use", true), ("new", "The same of the changed one", true)],
    },
    Tool {
        name: "render",
        about: "Draw the network: green allowed, red exposed, amber blocked.",
        args: &[
            ("config", "Text, paths or id", true),
            ("old", "Draw what changed since this one", false),
            ("out", "Write to this .svg or .png file instead of returning a picture", false),
        ],
    },
];

fn json(v: &impl serde::Serialize) -> Result<Content, String> {
    serde_json::to_string(v).map(Content::Text).map_err(|e| e.to_string())
}

fn render(a: &Value, s: &mut Session) -> Result<Content, String> {
    let i = s.open(a["config"].as_str().unwrap_or(""))?;
    let scene = match a["old"].as_str() {
        Some(old) => {
            let o = s.open(old)?;
            let (old, new) = (s.get(o)?, s.get(i)?);
            net_render::changes(&new.net, &diff(&old.net, &new.net))
        }
        None => {
            let h = s.get(i)?;
            net_render::report(&h.net, h.report())
        }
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
    let session = std::cell::RefCell::new(Session::default());
    crate::rpc::serve("netoracle", TOOLS, &|name, a| {
        let arg = |k: &str| a[k].as_str().unwrap_or("");
        let s = &mut *session.borrow_mut();
        match name {
            "spec" => Ok(Content::Text(net_parse::SPEC.into())),
            "verify" => json(&s.verify(arg("config"), arg("change"), arg("packets"))?),
            "diff" => {
                let (old, new) = (s.open(arg("old"))?, s.open(arg("new"))?);
                json(&diff(&s.get(old)?.net, &s.get(new)?.net))
            }
            _ => render(a, s),
        }
    })
}
