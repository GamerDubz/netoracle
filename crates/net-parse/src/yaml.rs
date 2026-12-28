//! YAML (and JSON, which is YAML) as a tree that remembers its lines.

use yaml_rust2::parser::{Event, MarkedEventReceiver, Parser};
use yaml_rust2::scanner::Marker;

#[derive(Clone, Debug, PartialEq)]
pub enum Kind {
    Null,
    Scalar(String),
    List(Vec<Node>),
    Map(Vec<(String, Node)>),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Node {
    pub line: u32,
    pub kind: Kind,
}

static NOTHING: Node = Node { line: 0, kind: Kind::Null };

impl Node {
    /// The value of a key, or a null that can be asked further.
    pub fn get(&self, key: &str) -> &Node {
        match &self.kind {
            Kind::Map(m) => m.iter().find(|x| x.0 == key).map_or(&NOTHING, |x| &x.1),
            _ => &NOTHING,
        }
    }
    pub fn at(&self, path: &[&str]) -> &Node {
        path.iter().fold(self, |n, k| n.get(k))
    }
    pub fn str(&self) -> Option<&str> {
        if let Kind::Scalar(s) = &self.kind { Some(s) } else { None }
    }
    pub fn list(&self) -> &[Node] {
        if let Kind::List(l) = &self.kind { l } else { &[] }
    }
    pub fn map(&self) -> &[(String, Node)] {
        if let Kind::Map(m) = &self.kind { m } else { &[] }
    }
    /// The key is written, even if its value is empty.
    pub fn has(&self, key: &str) -> bool {
        self.map().iter().any(|x| x.0 == key)
    }
}

#[derive(Default)]
struct Build {
    docs: Vec<Node>,
    stack: Vec<(Node, Option<String>, usize)>,
    anchors: Vec<(usize, Node)>,
}

impl Build {
    fn add(&mut self, n: Node, anchor: usize) {
        if anchor > 0 {
            self.anchors.push((anchor, n.clone()));
        }
        match self.stack.last_mut() {
            None => self.docs.push(n),
            Some((top, key, _)) => match &mut top.kind {
                Kind::List(l) => l.push(n),
                Kind::Map(m) => match key.take() {
                    None => *key = Some(if let Kind::Scalar(s) = n.kind { s } else { String::new() }),
                    Some(k) => m.push((k, n)),
                },
                _ => {}
            },
        }
    }
}

impl MarkedEventReceiver for Build {
    fn on_event(&mut self, ev: Event, mark: Marker) {
        let line = mark.line() as u32;
        match ev {
            Event::Scalar(s, style, a, _) => {
                let plain = style == yaml_rust2::scanner::TScalarStyle::Plain;
                let null = plain && matches!(s.as_str(), "" | "~" | "null");
                // A key is always text.
                let is_key = matches!(self.stack.last(), Some((Node { kind: Kind::Map(_), .. }, None, _)));
                let kind = if null && !is_key { Kind::Null } else { Kind::Scalar(s) };
                self.add(Node { line, kind }, a);
            }
            Event::SequenceStart(a, _) => self.stack.push((Node { line, kind: Kind::List(vec![]) }, None, a)),
            Event::MappingStart(a, _) => self.stack.push((Node { line, kind: Kind::Map(vec![]) }, None, a)),
            Event::SequenceEnd | Event::MappingEnd => {
                if let Some((n, _, a)) = self.stack.pop() {
                    self.add(n, a);
                }
            }
            Event::Alias(a) => {
                let n = self.anchors.iter().rev().find(|x| x.0 == a).map_or(NOTHING.clone(), |x| x.1.clone());
                self.add(n, 0);
            }
            _ => {}
        }
    }
}

pub fn read(text: &str) -> Result<Vec<Node>, (u32, String)> {
    let mut b = Build::default();
    Parser::new_from_str(text).load(&mut b, true).map_err(|e| (e.marker().line() as u32, e.to_string()))?;
    Ok(b.docs)
}
