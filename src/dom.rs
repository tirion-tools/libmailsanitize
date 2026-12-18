//! Post-sanitize document pass: the full transform (dark policy or fixed palette) and the hybrid
//! preflight. Tracks the background each element paints on so text colours can be chosen against
//! their real context.

use std::cell::RefCell;
use std::rc::Rc;

use lol_html::html_content::ContentType;
use lol_html::{RewriteStrSettings, element, rewrite_str, text};

use crate::color::{
    CANVAS, Palette, Policy, Rgb, blink_auto_dark_bg, contrast, map_bg, map_border, map_fg,
    parse_attr_color, required_contrast,
};
use crate::css::{
    BlockColors, Mode, SimpleRule, Stats, parse_style_attr, process_stylesheet,
    recolor_parsed_style_attr, scan_block,
};
use crate::image::{low_contrast_fraction, visible_pixels};
use crate::sanitize::{has_tag_ci, scan_html};

const BLACK: Rgb = Rgb::hex(0x000000);
const WHITE: Rgb = Rgb::hex(0xffffff);
const UA_LINK: Rgb = Rgb::hex(0x0000ee);
/// Transparent image gets a backdrop when more than this share of its visible pixels would
/// fall below 3:1 on the dark background (and did not on the original one).
pub const IMAGE_LOW_FRACTION: f32 = 0.25;

/// Unstyled text in dark mode (`strict` changes nothing on the canvas, which is never the
/// sender's background).
fn text_color(strict: bool) -> Rgb {
    map_fg(BLACK, CANVAS, WHITE, strict)
}
fn link_color(strict: bool) -> Rgb {
    map_fg(UA_LINK, CANVAS, WHITE, strict)
}

#[derive(Clone, Copy, PartialEq)]
struct Frame {
    orig_fg: Rgb,
    mapped_fg: Rgb,
    orig_bg: Rgb,
    mapped_bg: Rgb,
    image: bool,
    /// Inside an `<a href>` (the element itself included).
    link: bool,
}

struct Walker {
    mode: Mode,
    stack: Vec<Frame>,
    simple: Vec<SimpleRule>,
    simple_has_class: bool,
    simple_has_id: bool,
    link_orig: Rgb,
    link_mapped: Rgb,
    stats: Stats,
}

pub struct DomResult {
    pub html: String,
}

fn class_colors(
    simple: &[SimpleRule],
    tag: &str,
    classes: &[&str],
    id: Option<&str>,
) -> (BlockColors, Option<Rgb>) {
    let mut out = BlockColors::default();
    let mut rule_ctx_bg = None;
    for rule in simple {
        if rule.selectors.iter().any(|c| {
            c.matches(tag, classes, id)
                && (c.tag.is_some() || !c.classes.is_empty() || c.id.is_some())
        }) {
            if rule.colors.bg.is_some() {
                out.bg = rule.colors.bg;
            }
            if rule.colors.fg.is_some() {
                out.fg = rule.colors.fg;
                rule_ctx_bg = rule.colors.bg;
            }
            out.image |= rule.colors.image;
        }
    }
    (out, rule_ctx_bg)
}

fn prepend_style(existing: Option<String>, decl: &str) -> String {
    match existing {
        Some(s) if !s.trim().is_empty() => format!("{decl};{s}"),
        _ => decl.to_string(),
    }
}

/// After the sender's declarations, so it wins over an `!important` one of theirs too.
fn append_style(existing: Option<String>, decl: &str) -> String {
    match existing {
        Some(s) if !s.trim().is_empty() => format!("{s};{decl}"),
        _ => decl.to_string(),
    }
}

/// The fixed-palette pass over one element's colours. Inline colours and colour attributes
/// become the palette's (stylesheets were re-coloured before). A link and everything inside it
/// gets the link colour as an `!important` inline declaration, which no sender rule outranks, and
/// the link itself an underline, since the palette's link and text colours differ by hue more
/// than by contrast; an anchor that is no link gets the text colour the same way.
#[allow(clippy::too_many_arguments)]
fn fixed_colors(
    w: &mut Walker,
    el: &mut lol_html::html_content::Element,
    tag: &str,
    palette: Palette,
    link: bool,
    attr_bg: Option<Rgb>,
    font_fg: Option<Rgb>,
    mut new_style: Option<String>,
) {
    let mut set = |el: &mut lol_html::html_content::Element, name: &str, from: Rgb, to: Rgb| {
        w.stats.colors_seen += 1;
        // Fully transparent paints nothing and stays, as in stylesheets.
        if from.a > 0.001 {
            w.stats.colors_rewritten += u32::from(from != to);
            let _ = el.set_attribute(name, &to.css());
        }
    };
    if let Some(b) = attr_bg {
        set(el, "bgcolor", b, palette.bg);
    }
    if matches!(tag, "table" | "td" | "th")
        && let Some(c) = el
            .get_attribute("bordercolor")
            .as_deref()
            .and_then(parse_attr_color)
    {
        set(el, "bordercolor", c, palette.text);
    }
    if let Some(c) = font_fg {
        set(
            el,
            "color",
            c,
            if link { palette.link } else { palette.text },
        );
    }
    let anchor = tag == "a";
    if link {
        let mut decl = format!("color:{}!important", palette.link.css());
        if anchor {
            decl.push_str(";text-decoration:underline!important");
        }
        new_style = Some(append_style(new_style, &decl));
        w.stats.injected_text_colors += 1;
    } else if anchor {
        let decl = format!("color:{}!important", palette.text.css());
        new_style = Some(append_style(new_style, &decl));
        w.stats.injected_text_colors += 1;
    }
    if let Some(s) = new_style {
        let _ = el.set_attribute("style", &s);
    }
}

fn on_element(w: &mut Walker, el: &mut lol_html::html_content::Element) -> bool {
    let tag = el.tag_name();
    let parent = *w.stack.last().expect("root frame");
    let (cls, cls_rule_bg) = if w.simple.is_empty() {
        (BlockColors::default(), None)
    } else {
        let class_attr = if w.simple_has_class {
            el.get_attribute("class")
        } else {
            None
        };
        let classes: Vec<&str> = match class_attr.as_deref() {
            Some(c) if !c.is_empty() => c.split_whitespace().collect(),
            _ => Vec::new(),
        };
        let id = if w.simple_has_id {
            el.get_attribute("id")
        } else {
            None
        };
        class_colors(&w.simple, &tag, &classes, id.as_deref())
    };
    let style = el.get_attribute("style");
    let mut parsed_style = style.as_deref().and_then(parse_style_attr);
    let inline = parsed_style
        .as_mut()
        .map(|a| scan_block(&mut a.declarations))
        .unwrap_or_default();
    let attr_bg = el
        .get_attribute("bgcolor")
        .as_deref()
        .and_then(parse_attr_color);
    let font_fg = if tag == "font" {
        el.get_attribute("color")
            .as_deref()
            .and_then(parse_attr_color)
    } else {
        None
    };
    let strict = matches!(w.mode, Mode::Transform(Policy::Dark { strict: true }));
    let in_link = parent.link || (tag == "a" && el.has_attribute("href"));

    if tag == "body"
        && let Some(link) = el
            .get_attribute("data-gx-link")
            .as_deref()
            .and_then(parse_attr_color)
    {
        w.link_orig = link;
        w.link_mapped = map_fg(link, CANVAS, WHITE, strict);
        el.remove_attribute("data-gx-link");
    }

    // Precedence: inline style > class rule > presentational attribute.
    let own_bg = inline.bg.or(cls.bg).or(attr_bg);
    let own_image = inline.image || cls.image;
    let image = own_image || (parent.image && own_bg.is_none());
    let orig_bg = own_bg
        .map(|b| b.over(parent.orig_bg))
        .unwrap_or(parent.orig_bg);
    let mapped_bg = match (w.mode, own_bg) {
        (_, None) => parent.mapped_bg,
        (Mode::Transform(Policy::Dark { .. }), Some(b)) => map_bg(b).over(parent.mapped_bg),
        (Mode::Transform(Policy::Fixed(palette)), Some(_)) => palette.bg,
        (Mode::Scan, Some(_)) => blink_auto_dark_bg(orig_bg),
    };

    let mut orig_fg = parent.orig_fg;
    let mut mapped_fg = parent.mapped_fg;
    if tag == "a" {
        orig_fg = w.link_orig;
        mapped_fg = w.link_mapped;
    }

    match w.mode {
        Mode::Transform(policy @ Policy::Dark { .. }) => {
            let recolored = parsed_style.as_mut().and_then(|attr| {
                recolor_parsed_style_attr(
                    attr,
                    policy,
                    mapped_bg,
                    orig_bg,
                    image,
                    false,
                    &mut w.stats,
                )
            });
            drop(parsed_style);
            let mut new_style = recolored.or(style);
            if let Some(b) = attr_bg {
                w.stats.colors_seen += 1;
                let m = map_bg(b);
                if m != b {
                    w.stats.colors_rewritten += 1;
                }
                let _ = el.set_attribute("bgcolor", &m.css());
            }
            if matches!(tag.as_str(), "table" | "td" | "th")
                && let Some(c) = el
                    .get_attribute("bordercolor")
                    .as_deref()
                    .and_then(parse_attr_color)
            {
                w.stats.colors_seen += 1;
                let _ = el.set_attribute(
                    "bordercolor",
                    &map_border(c, parent.mapped_bg, parent.orig_bg).css(),
                );
            }
            if let Some(c) = font_fg {
                w.stats.colors_seen += 1;
                let m = if image {
                    c
                } else {
                    map_fg(c, mapped_bg, orig_bg, strict)
                };
                if m != c {
                    w.stats.colors_rewritten += 1;
                    w.stats.fg_contrast_fixes += 1;
                }
                let _ = el.set_attribute("color", &m.css());
            }

            // Effective text colour of this element after the stylesheet/inline rewrite.
            // Precedence: inline > class rule > <font color>; otherwise inherited (or link colour).
            let explicit = inline.fg.is_some() || (font_fg.is_some() && cls.fg.is_none());
            if let Some(fg) = inline.fg {
                orig_fg = fg;
                mapped_fg = if image {
                    fg
                } else {
                    map_fg(fg, mapped_bg, orig_bg, strict)
                };
            } else if let Some(fg) = cls.fg {
                orig_fg = fg;
                let rule_ctx = cls_rule_bg
                    .map(|b| map_bg(b).over(CANVAS))
                    .unwrap_or(CANVAS);
                let rule_orig = cls_rule_bg.map(|b| b.over(WHITE)).unwrap_or(WHITE);
                mapped_fg = map_fg(fg, rule_ctx, rule_orig, strict);
            } else if let Some(fg) = font_fg {
                orig_fg = fg;
                mapped_fg = if image {
                    fg
                } else {
                    map_fg(fg, mapped_bg, orig_bg, strict)
                };
            }
            // A class/inherited/link colour was chosen for another background than the one this
            // element paints on: inject an explicit colour picked against the real context.
            let context_changed = own_bg.is_some() || tag == "a" || cls.fg.is_some();
            let needed = required_contrast(orig_fg, mapped_bg, orig_bg, strict);
            if context_changed
                && !explicit
                && !image
                && contrast(mapped_fg.over(mapped_bg), mapped_bg) < needed
            {
                let desired = map_fg(orig_fg, mapped_bg, orig_bg, strict);
                new_style = Some(prepend_style(
                    new_style,
                    &format!("color:{}", desired.css()),
                ));
                mapped_fg = desired;
                w.stats.injected_text_colors += 1;
            }
            if let Some(s) = new_style {
                let _ = el.set_attribute("style", &s);
            }
        }
        Mode::Transform(Policy::Fixed(palette)) => {
            let recolored = parsed_style.as_mut().and_then(|attr| {
                recolor_parsed_style_attr(
                    attr,
                    Policy::Fixed(palette),
                    palette.bg,
                    palette.bg,
                    false,
                    in_link,
                    &mut w.stats,
                )
            });
            drop(parsed_style);
            fixed_colors(
                w,
                el,
                &tag,
                palette,
                in_link,
                attr_bg,
                font_fg,
                recolored.or(style),
            );
        }
        Mode::Scan => {}
    }

    if tag == "img"
        && let Some(px) = el
            .get_attribute("src")
            .and_then(|src| crate::sanitize::with_inline(&src, visible_pixels))
    {
        let low_new = low_contrast_fraction(&px, mapped_bg);
        let low_orig = low_contrast_fraction(&px, orig_bg.over(WHITE));
        if low_new > IMAGE_LOW_FRACTION && low_orig <= IMAGE_LOW_FRACTION {
            let backdrop = orig_bg.over(WHITE).css();
            let decl = match w.mode {
                Mode::Transform(_) => format!("background-color:{backdrop};border-radius:4px"),
                // `only light` stops Blink's forced darkening of the backdrop itself.
                Mode::Scan => {
                    format!("color-scheme:only light;background-color:{backdrop};border-radius:4px")
                }
            };
            let s = prepend_style(el.get_attribute("style"), &decl);
            let _ = el.set_attribute("style", &s);
            w.stats.image_backdrops += 1;
        }
    }

    let frame = Frame {
        orig_fg,
        mapped_fg,
        orig_bg,
        mapped_bg,
        image,
        link: in_link,
    };
    if frame != parent && el.can_have_content() {
        w.stack.push(frame);
        true
    } else {
        false
    }
}

pub fn process(sanitized: &str, mode: Mode) -> DomResult {
    // Pass 1: stylesheets (detect sender dark CSS, collect simple-selector colours, recolour).
    let has_style = has_tag_ci(sanitized, b"style");
    let sheets: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(Vec::new()));
    if has_style {
        let buffer = Rc::new(RefCell::new(String::new()));
        let (sheets, buffer) = (sheets.clone(), buffer.clone());
        scan_html(
            sanitized,
            RewriteStrSettings {
                element_content_handlers: vec![text!("style", move |t| {
                    buffer.borrow_mut().push_str(t.as_str());
                    if t.last_in_text_node() {
                        sheets
                            .borrow_mut()
                            .push(std::mem::take(&mut *buffer.borrow_mut()));
                    }
                    Ok(())
                })],
                ..RewriteStrSettings::new()
            },
        );
    }
    let mut stats = Stats::default();
    let mut sender_dark = false;
    let mut simple = Vec::new();
    let mut rewritten = Vec::new();
    for css in sheets.borrow().iter() {
        let r = process_stylesheet(css, mode);
        sender_dark |= r.sender_dark;
        simple.extend(r.simple);
        stats.colors_seen += r.stats.colors_seen;
        stats.colors_rewritten += r.stats.colors_rewritten;
        stats.fg_contrast_fixes += r.stats.fg_contrast_fixes;
        stats.sender_dark_rules_kept += r.stats.sender_dark_rules_kept;
        rewritten.push(r.css);
    }
    let mut link_orig = UA_LINK;
    for rule in &simple {
        let is_a = rule
            .selectors
            .iter()
            .any(|c| c.tag.as_deref() == Some("a") && c.classes.is_empty() && c.id.is_none());
        if let (true, Some(fg)) = (is_a, rule.colors.fg) {
            link_orig = fg;
        }
    }
    let root = match mode {
        Mode::Transform(Policy::Dark { strict }) => Frame {
            orig_fg: BLACK,
            mapped_fg: text_color(strict),
            orig_bg: WHITE,
            mapped_bg: CANVAS,
            image: false,
            link: false,
        },
        Mode::Transform(Policy::Fixed(palette)) => Frame {
            orig_fg: BLACK,
            mapped_fg: palette.text,
            orig_bg: WHITE,
            mapped_bg: palette.bg,
            image: false,
            link: false,
        },
        Mode::Scan => Frame {
            orig_fg: BLACK,
            mapped_fg: BLACK,
            orig_bg: WHITE,
            mapped_bg: blink_auto_dark_bg(WHITE),
            image: false,
            link: false,
        },
    };
    let simple_has_class = simple
        .iter()
        .any(|r| r.selectors.iter().any(|c| !c.classes.is_empty()));
    let simple_has_id = simple
        .iter()
        .any(|r| r.selectors.iter().any(|c| c.id.is_some()));
    let walker = Rc::new(RefCell::new(Walker {
        mode,
        stack: vec![root],
        simple,
        simple_has_class,
        simple_has_id,
        link_orig,
        link_mapped: match mode {
            Mode::Transform(Policy::Dark { strict }) => map_fg(link_orig, CANVAS, WHITE, strict),
            Mode::Transform(Policy::Fixed(palette)) => palette.link,
            Mode::Scan => link_orig,
        },
        stats,
    }));

    // Pass 2: elements.
    let head_css = match mode {
        Mode::Transform(Policy::Dark { strict }) => format!(
            "<style>:root{{color-scheme:dark!important}}:where(html){{background-color:{};color:{}}}:where(a:link),:where(a:visited){{color:{}}}</style>",
            CANVAS.css(),
            text_color(strict).css(),
            link_color(strict).css()
        ),
        // The palette on the root covers unstyled text; system colours follow the scheme.
        Mode::Transform(Policy::Fixed(palette)) => format!(
            "<style>:root{{color-scheme:{}!important;background-color:{}!important;color:{}!important}}:where(a:link),:where(a:visited){{color:{}}}</style>",
            if palette.dark { "dark" } else { "light" },
            palette.bg.css(),
            palette.text.css(),
            palette.link.css()
        ),
        // Sender ships dark CSS: opt the document out of Blink auto-dark and let it apply.
        // Otherwise neutralise any declared color-scheme so Blink's auto-dark applies.
        Mode::Scan if sender_dark => "<style>:root{color-scheme:light dark}</style>".to_string(),
        Mode::Scan => "<style>:root{color-scheme:normal!important}</style>".to_string(),
    };
    let (w1, w2) = (walker.clone(), walker.clone());
    let mut handlers = vec![
        element!("head", move |el| {
            el.append(&head_css, ContentType::Html);
            Ok(())
        }),
        element!("*", move |el| {
            if on_element(&mut w1.borrow_mut(), el)
                && let Some(handlers) = el.end_tag_handlers()
            {
                let w = w2.clone();
                handlers.push(Box::new(move |_end| {
                    w.borrow_mut().stack.pop();
                    Ok(())
                }));
            }
            Ok(())
        }),
    ];
    if has_style {
        let sheet_index = Rc::new(RefCell::new(0usize));
        let rewritten = Rc::new(rewritten);
        handlers.push(text!("style", move |t| {
            if t.last_in_text_node() {
                let mut i = sheet_index.borrow_mut();
                if mode != Mode::Scan {
                    t.replace(
                        rewritten.get(*i).map(String::as_str).unwrap_or(""),
                        ContentType::Html,
                    );
                }
                *i += 1;
            } else if mode != Mode::Scan {
                t.remove();
            }
            Ok(())
        }));
    }
    let html = rewrite_str(
        sanitized,
        RewriteStrSettings {
            element_content_handlers: handlers,
            ..RewriteStrSettings::new()
        },
    )
    .unwrap_or_default();
    DomResult { html }
}
