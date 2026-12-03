//! Sanitize pipeline: ammonia allowlist + lightningcss CSS reprint. Image sources become opaque
//! `<scheme>://<id>/` references (the caller's scheme); only the caller maps ids to bytes:
//! - `cid:` parts: id = [`cid_resource_id`] of the Content-ID, kept only when the caller listed
//!   that id, recorded in `resource_ids_used`;
//! - http(s) images: a sanitizer-assigned placeholder id `img-N` (manifest `remote_images`, at
//!   most [`MAX_REMOTE_IMAGES`]); the caller supplies them later or shows the placeholder;
//! - inline `data:` PNG/JPEG (`<img src>` and CSS `url()`): decoded from base64 into
//!   `inline` (manifest `inline_images`, id `dat-N`, identical bytes share an id, at most
//!   [`MAX_INLINE_IMAGES`] and [`MAX_INLINE_BYTES`]); the document never carries image bytes, so
//!   the caller decides what (if anything) a renderer's image decoders see;
//! - every other source is dropped.
//!
//! With images off ([`crate::Images::Off`]) every kept `<img>` source becomes the fixed
//! [`OFF_RESOURCE_ID`] (the caller's placeholder), CSS images are dropped, and the manifest lists
//! no CID, inline or remote image.
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use lol_html::{RewriteStrSettings, element, rewrite_str, text};

use crate::color::parse_attr_color;
use crate::css::{sanitize_link_style_attr, sanitize_style_attr, sanitize_stylesheet};
use crate::text::url_as_parsed;

#[derive(Default)]
struct Prescan {
    color_scheme: Option<String>,
    body_bg: Option<String>,
    body_text: Option<String>,
    body_link: Option<String>,
    body_style: Option<String>,
}

fn builder() -> ammonia::Builder<'static> {
    let mut b = ammonia::Builder::default();
    b.tags(HashSet::from([
        "a",
        "abbr",
        "b",
        "big",
        "blockquote",
        "br",
        "center",
        "code",
        "div",
        "em",
        "font",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "hr",
        "i",
        "img",
        "li",
        "mark",
        "ol",
        "p",
        "pre",
        "s",
        "small",
        "span",
        "strike",
        "strong",
        "style",
        "sub",
        "sup",
        "table",
        "tbody",
        "td",
        "tfoot",
        "th",
        "thead",
        "tr",
        "tt",
        "u",
        "ul",
    ]))
    .clean_content_tags(HashSet::from(["script", "title"]))
    .generic_attributes(HashSet::from([
        "style", "class", "id", "dir", "lang", "title", "align", "valign", "width", "height",
        "bgcolor", "role",
    ]))
    .tag_attributes(HashMap::from([
        ("a", HashSet::from(["href"])),
        ("img", HashSet::from(["src", "alt", "border"])),
        (
            "table",
            HashSet::from(["border", "cellpadding", "cellspacing", "bordercolor"]),
        ),
        (
            "td",
            HashSet::from(["colspan", "rowspan", "nowrap", "bordercolor"]),
        ),
        (
            "th",
            HashSet::from(["colspan", "rowspan", "nowrap", "bordercolor"]),
        ),
        ("font", HashSet::from(["color", "face", "size"])),
        ("ol", HashSet::from(["start", "type"])),
    ]))
    .url_schemes(HashSet::from(["http", "https", "mailto", "data", "cid"]))
    .link_rel(Some("noopener noreferrer"))
    .attribute_filter(|element, attribute, value| match (element, attribute) {
        // Schemes are read as the browser reads them (`"\x01data:…"` is a `data:` URL).
        ("img", "src") => {
            let url = url_as_parsed(value);
            let v = url.to_ascii_lowercase();
            if v.starts_with("data:") {
                map_inline(&url).map(Cow::Owned)
            } else if v.starts_with("cid:") {
                map_cid(&url).map(Cow::Owned)
            } else {
                map_remote(value).map(Cow::Owned)
            }
        }
        (_, "href") => map_href(value).map(Cow::Owned),
        ("a", "style") => sanitize_link_style_attr(value).map(Cow::Owned),
        (_, "style") => sanitize_style_attr(value).map(Cow::Owned),
        _ => Some(Cow::Borrowed(value)),
    });
    b
}

/// Upper bounds on the manifest (the caller re-checks them).
pub const MAX_CID_IDS: usize = 64;
pub const MAX_REMOTE_IMAGES: usize = 256;
pub const MAX_RESOURCE_ID: usize = 64;
/// Distinct inline (`data:`) images per document; more are dropped.
pub const MAX_INLINE_IMAGES: usize = 64;
/// Decoded bytes of all inline images of a document; an image over the total is dropped.
pub const MAX_INLINE_BYTES: usize = 8 << 20;
/// The one resource id every image source gets with images off.
pub const OFF_RESOURCE_ID: &str = "off";

/// Resource id of a Content-ID (without `<>`): `cid-` + FNV-1a-64 of its bytes, lowercase hex.
/// Callers compute the same id for the parts they can supply.
pub fn cid_resource_id(content_id: &[u8]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in content_id {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("cid-{h:016x}")
}

/// `[a-z0-9-]{1,64}`.
pub fn valid_resource_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_RESOURCE_ID
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Per-document state; [`begin`] resets it, [`finish`] takes it out.
#[derive(Default)]
pub struct Resources {
    /// `<scheme>://` of the rewritten references.
    pub prefix: String,
    pub cid_allowed: Vec<String>,
    pub cid_used: Vec<String>,
    /// (placeholder id, canonical URL, width, height).
    pub remote: Vec<(String, String, u32, u32)>,
    pub remote_dropped: u32,
    /// (id `dat-N`, decoded PNG/JPEG bytes as the sender wrote them).
    pub inline: Vec<(String, Vec<u8>)>,
    pub inline_bytes: usize,
    pub inline_dropped: u32,
    pub images_off: bool,
    /// The listed form ([`crate::text::link_target`]) of every distinct link the document keeps;
    /// at most [`crate::MAX_LINKS`].
    pub links: HashSet<String>,
}

thread_local! {
    static RESOURCES: RefCell<Resources> = RefCell::new(Resources::default());
}

pub fn begin(scheme: &str, cid_allowed: Vec<String>, images_off: bool) {
    RESOURCES.with(|r| {
        *r.borrow_mut() = Resources {
            prefix: format!("{scheme}://"),
            cid_allowed,
            images_off,
            ..Resources::default()
        }
    });
}

pub fn finish() -> Resources {
    RESOURCES.with(|r| std::mem::take(&mut *r.borrow_mut()))
}

fn percent_decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(h), Some(l)) = (
                (b[i + 1] as char).to_digit(16),
                (b[i + 2] as char).to_digit(16),
            )
        {
            out.push((h * 16 + l) as u8);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

fn off_reference() -> Option<String> {
    RESOURCES.with(|r| {
        let r = r.borrow();
        r.images_off
            .then(|| format!("{}{OFF_RESOURCE_ID}/", r.prefix))
    })
}

/// The payload bytes of `data:image/png;base64,…` or `data:image/jpeg;base64,…` (ASCII case of the
/// prefix ignored, whitespace in the payload skipped); None for any other `data:` URL.
fn inline_payload(value: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    let v = value.trim();
    let head = v.get(..23)?.to_ascii_lowercase();
    let rest = if head.starts_with("data:image/png;base64,") {
        &v[22..]
    } else if head.starts_with("data:image/jpeg;base64,") {
        &v[23..]
    } else {
        return None;
    };
    let clean: Vec<u8> = rest.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    base64::engine::general_purpose::STANDARD.decode(clean).ok()
}

/// `<scheme>://dat-N/` for an inline PNG/JPEG within the caps (or the off placeholder for an
/// `<img>` with images off); None drops the source.
fn map_inline(value: &str) -> Option<String> {
    if let Some(off) = off_reference() {
        return Some(off);
    }
    let bytes = inline_payload(value).filter(|b| !b.is_empty());
    RESOURCES.with(|r| {
        let mut r = r.borrow_mut();
        let Some(bytes) = bytes else {
            r.inline_dropped = r.inline_dropped.saturating_add(1);
            return None;
        };
        if let Some((id, _)) = r.inline.iter().find(|(_, b)| *b == bytes) {
            return Some(format!("{}{id}/", r.prefix));
        }
        if r.inline.len() >= MAX_INLINE_IMAGES || r.inline_bytes + bytes.len() > MAX_INLINE_BYTES {
            r.inline_dropped = r.inline_dropped.saturating_add(1);
            return None;
        }
        let id = format!("dat-{}", r.inline.len());
        r.inline_bytes += bytes.len();
        r.inline.push((id.clone(), bytes));
        Some(format!("{}{id}/", r.prefix))
    })
}

/// CSS `url()`: an inline PNG/JPEG becomes its `<scheme>://dat-N/` reference; a reference this
/// document already carries (the dark pass re-reads sanitized CSS) is kept; anything else, and
/// every image with images off, is refused (None).
pub fn map_css_url(url: &str) -> Option<String> {
    if RESOURCES.with(|r| r.borrow().images_off) {
        return None;
    }
    if url.trim_start().to_ascii_lowercase().starts_with("data:") {
        return map_inline(url);
    }
    RESOURCES.with(|r| {
        let r = r.borrow();
        let id = url.strip_prefix(r.prefix.as_str())?.strip_suffix('/')?;
        r.inline
            .iter()
            .any(|(i, _)| i == id)
            .then(|| url.to_string())
    })
}

/// Runs `f` on the bytes an inline reference (`<scheme>://dat-N/`) of this document names.
pub fn with_inline<T>(src: &str, f: impl FnOnce(&[u8]) -> Option<T>) -> Option<T> {
    RESOURCES.with(|r| {
        let r = r.borrow();
        let id = src
            .trim()
            .strip_prefix(r.prefix.as_str())?
            .strip_suffix('/')?;
        let (_, bytes) = r.inline.iter().find(|(i, _)| i == id)?;
        f(bytes)
    })
}

fn map_cid(reference: &str) -> Option<String> {
    if let Some(off) = off_reference() {
        return Some(off);
    }
    let id = cid_resource_id(&percent_decode(&reference[4..]));
    RESOURCES.with(|r| {
        let mut r = r.borrow_mut();
        if !r.cid_allowed.contains(&id) {
            return None;
        }
        if !r.cid_used.contains(&id) {
            r.cid_used.push(id.clone());
        }
        Some(format!("{}{id}/", r.prefix))
    })
}

fn map_remote(value: &str) -> Option<String> {
    if let Some(off) = off_reference() {
        return Some(off);
    }
    let url = match crate::text::link_target(value) {
        crate::text::LinkOut::Url(u) if u.starts_with("http") => Some(u),
        _ => None,
    };
    RESOURCES.with(|r| {
        let mut r = r.borrow_mut();
        match url {
            Some(u) if r.remote.len() < MAX_REMOTE_IMAGES => {
                let id = format!("img-{}", r.remote.len());
                r.remote.push((id.clone(), u, 0, 0));
                Some(format!("{}{id}/", r.prefix))
            }
            _ => {
                r.remote_dropped = r.remote_dropped.saturating_add(1);
                None
            }
        }
    })
}

/// A kept link target, or None (the href is dropped and the anchor is inert):
/// - http(s): rewritten to its WHATWG serialisation (the URL the renderer reports when it is
///   clicked, so the manifest lists the same link the caller is asked to open); an href that does
///   not parse is dropped;
/// - mailto: kept as written;
/// - `data:` and `cid:`: dropped;
/// - other schemes: ammonia's scheme allowlist has already dropped them; relative references pass.
///
/// Every kept http(s) and mailto link is in the manifest when it is visible: one whose listed form
/// is over [`crate::MAX_URL`] bytes, or a new distinct link beyond [`crate::MAX_LINKS`], is
/// dropped instead of staying clickable but unlisted.
fn map_href(value: &str) -> Option<String> {
    let lower = url_as_parsed(value).to_ascii_lowercase();
    if lower.starts_with("data:") || lower.starts_with("cid:") {
        return None;
    }
    let href = if lower.starts_with("http:") || lower.starts_with("https:") {
        let u = url::Url::parse(value).ok()?;
        if !matches!(u.scheme(), "http" | "https") {
            return None;
        }
        String::from(u)
    } else if lower.starts_with("mailto:") {
        value.to_string()
    } else {
        return Some(value.to_string());
    };
    let crate::text::LinkOut::Url(listed) = crate::text::link_target(&href) else {
        return None;
    };
    RESOURCES.with(|r| {
        let mut r = r.borrow_mut();
        if !r.links.contains(&listed) {
            if r.links.len() >= crate::MAX_LINKS {
                return None;
            }
            r.links.insert(listed);
        }
        Some(href)
    })
}

/// Records the rendered size hint of a remote placeholder (`img-N`).
fn note_size(src: &str, w: Option<String>, h: Option<String>) {
    let Some(n) = RESOURCES.with(|r| {
        src.strip_prefix(r.borrow().prefix.as_str())?
            .strip_prefix("img-")?
            .strip_suffix('/')?
            .parse::<usize>()
            .ok()
    }) else {
        return;
    };
    let px = |v: Option<String>| {
        v.and_then(|v| v.trim().trim_end_matches("px").parse::<u32>().ok())
            .unwrap_or(0)
            .min(16384)
    };
    RESOURCES.with(|r| {
        if let Some(e) = r.borrow_mut().remote.get_mut(n) {
            e.2 = px(w);
            e.3 = px(h);
        }
    });
}

thread_local! {
    static BUILDER: ammonia::Builder<'static> = builder();
}

/// The sanitized document and ammonia's elements (for the output check).
pub fn sanitize(input: &str) -> (String, crate::roundtrip::Elements) {
    // 1. Pre-scan for document-level presentation that fragment sanitizing would drop.
    let pre = Rc::new(RefCell::new(Prescan::default()));
    let (p1, p2) = (pre.clone(), pre.clone());
    let _ = rewrite_str(
        input,
        RewriteStrSettings {
            element_content_handlers: vec![
                element!("meta[name]", move |el| {
                    let name = el
                        .get_attribute("name")
                        .unwrap_or_default()
                        .to_ascii_lowercase();
                    if name == "color-scheme" || name == "supported-color-schemes" {
                        p1.borrow_mut().color_scheme = el.get_attribute("content");
                    }
                    Ok(())
                }),
                element!("body", move |el| {
                    let mut p = p2.borrow_mut();
                    p.body_bg = el.get_attribute("bgcolor");
                    p.body_text = el.get_attribute("text");
                    p.body_link = el.get_attribute("link");
                    p.body_style = el.get_attribute("style");
                    Ok(())
                }),
            ],
            ..RewriteStrSettings::new()
        },
    );
    let pre = pre.borrow();

    // 2. Allowlist sanitize (style attributes are re-serialised through lightningcss). The output
    //    check compares the finished document with these elements.
    let cleaned = BUILDER.with(|b| b.clean(input).to_string());
    let elements = crate::roundtrip::expected(&cleaned);

    // 3. Re-serialise <style> sheets through the CSS sanitizer.
    let buffer = Rc::new(RefCell::new(String::new()));
    let buf = buffer.clone();
    let cleaned = rewrite_str(
        &cleaned,
        RewriteStrSettings {
            element_content_handlers: vec![
                text!("style", move |t| {
                    buf.borrow_mut().push_str(t.as_str());
                    if t.last_in_text_node() {
                        let css = sanitize_stylesheet(&buf.borrow());
                        buf.borrow_mut().clear();
                        t.replace(&css, lol_html::html_content::ContentType::Html);
                    } else {
                        t.remove();
                    }
                    Ok(())
                }),
                element!("img[src]", |el| {
                    if let Some(src) = el.get_attribute("src") {
                        note_size(&src, el.get_attribute("width"), el.get_attribute("height"));
                    }
                    Ok(())
                }),
            ],
            ..RewriteStrSettings::new()
        },
    )
    .unwrap_or_default();

    // 4. Rebuild a document; body presentation is re-applied to the new <body> so sender
    //    `body { … }` rules (e.g. in their dark media query) still target the same element.
    let mut head = String::new();
    if let Some(cs) = &pre.color_scheme
        && cs.to_ascii_lowercase().contains("dark")
    {
        head.push_str("<style>:root{color-scheme:light dark}</style>");
    }
    let mut wrapper_style = String::new();
    if let Some(c) = pre.body_bg.as_deref().and_then(parse_attr_color) {
        wrapper_style.push_str(&format!("background-color:{};", c.css()));
    }
    if let Some(c) = pre.body_text.as_deref().and_then(parse_attr_color) {
        wrapper_style.push_str(&format!("color:{};", c.css()));
    }
    if let Some(s) = pre.body_style.as_deref().and_then(sanitize_style_attr) {
        wrapper_style.push_str(&s);
    }
    let mut body_attrs = String::from(BODY_CLASS);
    if let Some(c) = pre.body_link.as_deref().and_then(parse_attr_color) {
        head.push_str(&format!(
            "<style>:where(.gx-body) :where(a:link,a:visited){{color:{}}}</style>",
            c.css()
        ));
        body_attrs.push_str(&format!(" data-gx-link=\"{}\"", c.css()));
    }
    if !wrapper_style.is_empty() {
        body_attrs.push_str(&format!(
            " style=\"{}\"",
            wrapper_style.replace('&', "&amp;").replace('"', "&quot;")
        ));
    }
    (frame(&head, &body_attrs, &cleaned), elements)
}

const BODY_CLASS: &str = " class=\"gx-body\"";

/// The document around a body: `head` after the charset, `body_attrs` after `<body`.
fn frame(head: &str, body_attrs: &str, body: &str) -> String {
    format!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\">{head}</head><body{body_attrs}>{body}</body></html>"
    )
}

/// The plain-text fallback as a document in the same frame, its body marked
/// `data-gx-fallback="text"`.
pub fn text_document(text: &str) -> String {
    let mut body = String::with_capacity(text.len() + 64);
    body.push_str("<div style=\"white-space:pre-wrap\">");
    for c in text.chars() {
        match c {
            '&' => body.push_str("&amp;"),
            '<' => body.push_str("&lt;"),
            '>' => body.push_str("&gt;"),
            _ => body.push(c),
        }
    }
    body.push_str("</div>");
    frame(
        "",
        &format!("{BODY_CLASS} data-gx-fallback=\"text\""),
        &body,
    )
}
