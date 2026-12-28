//! A drawing as a list of shapes, written out as SVG or painted into a PNG.

pub type Rgb = [u8; 3];

#[derive(Clone, Debug)]
pub enum Shape {
    Rect {
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        r: f32,
        fill: Option<Rgb>,
        line: Option<Rgb>,
    },
    Circle {
        x: f32,
        y: f32,
        r: f32,
        fill: Rgb,
    },
    /// A cubic curve through control points, optionally dashed, optionally with an arrow head.
    Curve {
        p: [(f32, f32); 4],
        color: Rgb,
        width: f32,
        dash: bool,
        arrow: bool,
    },
    Line {
        a: (f32, f32),
        b: (f32, f32),
        color: Rgb,
        width: f32,
    },
    Text {
        x: f32,
        y: f32,
        size: f32,
        color: Rgb,
        bold: bool,
        anchor: Anchor,
        text: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Anchor {
    Start,
    Middle,
    End,
}

pub struct Scene {
    pub w: f32,
    pub h: f32,
    pub title: String,
    pub shapes: Vec<Shape>,
    /// The shapes and the height without the list, and where the drawing starts below the title.
    pub(crate) bare: (usize, f32, f32),
    pub(crate) top: f32,
}

/// Advance widths of Roboto for the characters 32 to 126, in thousandths of the size.
#[rustfmt::skip]
const WIDTHS: [u16; 95] = [
    249, 263, 326, 623, 563, 731, 623, 175, 332, 335, 432, 567, 197, 274, 268, 415, 563, 563, 563, 563, 563, 563, 563, 563,
    563, 563, 252, 256, 508, 563, 523, 476, 895, 647, 639, 633, 659, 584, 583, 682, 713, 283, 552, 643, 540, 878, 713, 682,
    641, 682, 663, 624, 586, 677, 632, 883, 632, 610, 598, 270, 413, 270, 418, 455, 313, 550, 568, 531, 568, 529, 345, 568,
    568, 252, 259, 513, 252, 874, 568, 568, 568, 568, 343, 523, 346, 568, 503, 757, 503, 503, 503, 340, 248, 340, 679,
];

pub fn width(s: &str, size: f32) -> f32 {
    s.chars().map(|c| WIDTHS.get((c as usize).wrapping_sub(32)).copied().unwrap_or(600) as f32).sum::<f32>() * size / 1000.0
}

/// Cuts text so that it fits, with an ellipsis. Viewers may have a slightly wider font, hence the margin.
pub fn fit(s: &str, size: f32, max: f32) -> String {
    if width(s, size) * 1.04 <= max {
        return s.into();
    }
    let mut out = String::new();
    for c in s.chars() {
        out.push(c);
        if width(&out, size) * 1.04 + size > max {
            break;
        }
    }
    out.pop();
    out.trim_end().to_string() + "…"
}

fn hex(c: Rgb) -> String {
    format!("#{:02x}{:02x}{:02x}", c[0], c[1], c[2])
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// A number with at most one decimal, so that the same drawing always gives the same bytes.
fn n(v: f32) -> String {
    let r = (v * 10.0).round() / 10.0;
    if r.fract() == 0.0 { format!("{}", r as i64) } else { format!("{r:.1}") }
}

/// The two back corners of an arrow head at the end of a curve.
fn head(p: &[(f32, f32); 4]) -> [(f32, f32); 3] {
    let (e, c) = (p[3], if p[2] == p[3] { p[0] } else { p[2] });
    let (dx, dy) = (e.0 - c.0, e.1 - c.1);
    let l = dx.hypot(dy).max(0.01);
    let (dx, dy) = (dx / l * 8.0, dy / l * 8.0);
    [e, (e.0 - dx - dy * 0.55, e.1 - dy + dx * 0.55), (e.0 - dx + dy * 0.55, e.1 - dy - dx * 0.55)]
}

impl Scene {
    /// Leaves out the title and the list, for a page that shows them itself. Only for SVG.
    pub fn only_network(mut self) -> Self {
        let (n, h, top) = self.bare;
        self.shapes.truncate(n);
        self.shapes.remove(1);
        (self.h, self.top) = (h - top, top);
        self
    }

    pub fn svg(&self) -> String {
        let (w, h) = (n(self.w), n(self.h));
        let mut o = format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{w}\" height=\"{h}\" viewBox=\"0 {} {w} {h}\" role=\"img\" font-family=\"Roboto,system-ui,'Segoe UI',Arial,sans-serif\">\n<title>{}</title>\n",
            n(self.top),
            escape(&self.title)
        );
        for s in &self.shapes {
            match s {
                Shape::Rect { x, y, w, h, r, fill, line } => {
                    o += &format!("<rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\"", n(*x), n(*y), n(*w), n(*h));
                    if *r > 0.0 {
                        o += &format!(" rx=\"{}\"", n(*r));
                    }
                    o += &format!(" fill=\"{}\"", fill.map_or("none".into(), hex));
                    if let Some(l) = line {
                        o += &format!(" stroke=\"{}\"", hex(*l));
                    }
                    o += "/>\n";
                }
                Shape::Circle { x, y, r, fill } => {
                    o += &format!("<circle cx=\"{}\" cy=\"{}\" r=\"{}\" fill=\"{}\"/>\n", n(*x), n(*y), n(*r), hex(*fill))
                }
                Shape::Line { a, b, color, width } => {
                    o += &format!(
                        "<path d=\"M{} {}L{} {}\" stroke=\"{}\" stroke-width=\"{}\" stroke-linecap=\"round\"/>\n",
                        n(a.0),
                        n(a.1),
                        n(b.0),
                        n(b.1),
                        hex(*color),
                        n(*width)
                    );
                }
                Shape::Curve { p, color, width, dash, arrow } => {
                    o += &format!(
                        "<path d=\"M{} {}C{} {} {} {} {} {}\" fill=\"none\" stroke=\"{}\" stroke-width=\"{}\"{}/>\n",
                        n(p[0].0),
                        n(p[0].1),
                        n(p[1].0),
                        n(p[1].1),
                        n(p[2].0),
                        n(p[2].1),
                        n(p[3].0),
                        n(p[3].1),
                        hex(*color),
                        n(*width),
                        if *dash { " stroke-dasharray=\"5 4\"" } else { "" }
                    );
                    if *arrow {
                        let [a, b, c] = head(p);
                        o += &format!(
                            "<path d=\"M{} {}L{} {}L{} {}Z\" fill=\"{}\"/>\n",
                            n(a.0),
                            n(a.1),
                            n(b.0),
                            n(b.1),
                            n(c.0),
                            n(c.1),
                            hex(*color)
                        );
                    }
                }
                Shape::Text { x, y, size, color, bold, anchor, text } => {
                    let a = match anchor {
                        Anchor::Start => "",
                        Anchor::Middle => " text-anchor=\"middle\"",
                        Anchor::End => " text-anchor=\"end\"",
                    };
                    let b = if *bold { " font-weight=\"600\"" } else { "" };
                    o += &format!(
                        "<text x=\"{}\" y=\"{}\" font-size=\"{}\" fill=\"{}\"{a}{b}>{}</text>\n",
                        n(*x),
                        n(*y),
                        n(*size),
                        hex(*color),
                        escape(text)
                    );
                }
            }
        }
        o + "</svg>\n"
    }

    /// Paints the drawing, twice as large as its nominal size unless that would be huge.
    #[cfg(feature = "png")]
    pub fn png(&self) -> Result<Vec<u8>, String> {
        use tiny_skia::*;
        const FONT: &[u8] = include_bytes!("roboto.ttf");
        let font = ttf_parser::Face::parse(FONT, 0).map_err(|e| e.to_string())?;
        let scale = (16000.0 / self.w.max(self.h)).min(2.0);
        let mut map =
            Pixmap::new((self.w * scale).ceil() as u32, (self.h * scale).ceil() as u32).ok_or("the drawing is empty")?;
        let t = Transform::from_scale(scale, scale);
        let paint = |c: Rgb| {
            let mut p = Paint { anti_alias: true, ..Paint::default() };
            p.set_color_rgba8(c[0], c[1], c[2], 255);
            p
        };
        let stroke = |width: f32| Stroke { width, line_cap: LineCap::Round, ..Stroke::default() };
        for s in &self.shapes {
            match s {
                Shape::Rect { x, y, w, h, r, fill, line } => {
                    let (x, y, w, h, r) = (*x, *y, *w, *h, *r);
                    let k = r * 0.4477;
                    let mut b = PathBuilder::new();
                    b.move_to(x + r, y);
                    b.line_to(x + w - r, y);
                    b.cubic_to(x + w - k, y, x + w, y + k, x + w, y + r);
                    b.line_to(x + w, y + h - r);
                    b.cubic_to(x + w, y + h - k, x + w - k, y + h, x + w - r, y + h);
                    b.line_to(x + r, y + h);
                    b.cubic_to(x + k, y + h, x, y + h - k, x, y + h - r);
                    b.line_to(x, y + r);
                    b.cubic_to(x, y + k, x + k, y, x + r, y);
                    b.close();
                    let Some(p) = b.finish() else { continue };
                    if let Some(f) = fill {
                        map.fill_path(&p, &paint(*f), FillRule::Winding, t, None);
                    }
                    if let Some(l) = line {
                        map.stroke_path(&p, &paint(*l), &stroke(1.0), t, None);
                    }
                }
                Shape::Circle { x, y, r, fill } => {
                    if let Some(p) = PathBuilder::from_circle(*x, *y, *r) {
                        map.fill_path(&p, &paint(*fill), FillRule::Winding, t, None);
                    }
                }
                Shape::Line { a, b: e, color, width } => {
                    let mut b = PathBuilder::new();
                    b.move_to(a.0, a.1);
                    b.line_to(e.0, e.1);
                    if let Some(p) = b.finish() {
                        map.stroke_path(&p, &paint(*color), &stroke(*width), t, None);
                    }
                }
                Shape::Curve { p, color, width, dash, arrow } => {
                    let mut b = PathBuilder::new();
                    b.move_to(p[0].0, p[0].1);
                    b.cubic_to(p[1].0, p[1].1, p[2].0, p[2].1, p[3].0, p[3].1);
                    if let Some(path) = b.finish() {
                        let mut s = stroke(*width);
                        s.line_cap = LineCap::Butt;
                        if *dash {
                            s.dash = StrokeDash::new(vec![5.0, 4.0], 0.0);
                        }
                        map.stroke_path(&path, &paint(*color), &s, t, None);
                    }
                    if *arrow {
                        let [x, y, z] = head(p);
                        let mut b = PathBuilder::new();
                        b.move_to(x.0, x.1);
                        b.line_to(y.0, y.1);
                        b.line_to(z.0, z.1);
                        b.close();
                        if let Some(p) = b.finish() {
                            map.fill_path(&p, &paint(*color), FillRule::Winding, t, None);
                        }
                    }
                }
                Shape::Text { x, y, size, color, bold, anchor, text } => {
                    let k = size / font.units_per_em() as f32;
                    let w = width(text, *size);
                    let mut at = match anchor {
                        Anchor::Start => *x,
                        Anchor::Middle => x - w / 2.0,
                        Anchor::End => x - w,
                    };
                    for c in text.chars() {
                        let id = font.glyph_index(c).or(font.glyph_index('?')).unwrap_or_default();
                        let mut o = Outline(PathBuilder::new());
                        font.outline_glyph(id, &mut o);
                        if let Some(p) = o.0.finish() {
                            let g = t.pre_translate(at, *y).pre_scale(k, -k);
                            map.fill_path(&p, &paint(*color), FillRule::Winding, g, None);
                            if *bold {
                                // One weight is embedded; a thin outline makes it heavier.
                                map.stroke_path(&p, &paint(*color), &stroke(0.035 / k * size), g, None);
                            }
                        }
                        at += font.glyph_hor_advance(id).unwrap_or(0) as f32 * k;
                    }
                }
            }
        }
        return map.encode_png().map_err(|e| e.to_string());

        struct Outline(PathBuilder);
        impl ttf_parser::OutlineBuilder for Outline {
            fn move_to(&mut self, x: f32, y: f32) {
                self.0.move_to(x, y);
            }
            fn line_to(&mut self, x: f32, y: f32) {
                self.0.line_to(x, y);
            }
            fn quad_to(&mut self, a: f32, b: f32, x: f32, y: f32) {
                self.0.quad_to(a, b, x, y);
            }
            fn curve_to(&mut self, a: f32, b: f32, c: f32, d: f32, x: f32, y: f32) {
                self.0.cubic_to(a, b, c, d, x, y);
            }
            fn close(&mut self) {
                self.0.close();
            }
        }
    }
}
