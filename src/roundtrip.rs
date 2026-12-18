//! The output check: a defence in depth that does not depend on how the document was built. The
//! finished document is parsed again with html5ever (ammonia's parser) and must have the shape the
//! sanitizer meant:
//! - the root holds a head and a body; the head holds the frame only: one `<meta>`, then
//!   `<style>` elements;
//! - the body holds ammonia's elements, in the same order and nesting (ammonia's tree as html5ever
//!   parses its serialisation; the tree itself is not ammonia's public API);
//! - no `<style>` text contains `</`.
//!
//! A document that fails the check is replaced by the plain-text fallback (`crate::sanitize`).
use std::borrow::Cow;
use std::cell::RefCell;

use html5ever::tendril::{StrTendril, TendrilSink};
use html5ever::tree_builder::{ElementFlags, NodeOrText, QuirksMode, TreeSink};
use html5ever::{
    Attribute, LocalName, ParseOpts, QualName, local_name, ns, parse_document, parse_fragment,
};

/// Elements in tree order (pre-order), each with its depth below the root.
pub type Elements = Vec<(usize, QualName)>;

/// The elements of ammonia's output, parsed as ammonia parses its input (a fragment in a `<div>`).
pub fn expected(fragment: &str) -> Elements {
    let cap = (fragment.len() / 32).clamp(16, 4096);
    let tree = parse_fragment(
        Tree::new(false, cap),
        ParseOpts::default(),
        QualName::new(None, ns!(html), local_name!("div")),
        vec![],
        false,
    )
    .one(fragment);
    let nodes = tree.nodes.into_inner();
    child(&nodes, 0, local_name!("html"))
        .map(|root| elements(&nodes, root))
        .unwrap_or_default()
}

/// Whether `document` parses to the sanitizer's frame around exactly the `expected` elements.
pub fn holds(expected: &Elements, document: &str) -> bool {
    let tree =
        parse_document(Tree::new(true, expected.len() + 16), ParseOpts::default()).one(document);
    let nodes = tree.nodes.into_inner();
    let texts = tree.texts.into_inner();
    let Some(html) = child(&nodes, 0, local_name!("html")) else {
        return false;
    };
    let (Some(head), Some(body)) = (
        child(&nodes, html, local_name!("head")),
        child(&nodes, html, local_name!("body")),
    ) else {
        return false;
    };
    let frame = [local_name!("head"), local_name!("body")];
    let root_ok = element_children(&nodes, html).eq(frame.iter());
    let mut head_names = element_children(&nodes, head);
    let head_ok = head_names.next() == Some(&local_name!("meta"))
        && head_names.all(|n| *n == local_name!("style"));
    let styles_ok = texts.is_empty()
        || nodes
            .iter()
            .filter(|n| is_style(n.name.as_ref()))
            .all(|n| style_text_ok(&nodes, &texts, n));
    root_ok && head_ok && styles_ok && elements_eq(&nodes, body, expected)
}

fn is_style(name: Option<&QualName>) -> bool {
    name.is_some_and(|q| q.local == local_name!("style"))
}

fn style_text_ok(nodes: &[Node], texts: &[(u32, String)], n: &Node) -> bool {
    let mut c = n.first_child;
    let mut first: Option<&str> = None;
    let mut buf: Option<String> = None;
    while c != NONE {
        if let Ok(i) = texts.binary_search_by_key(&c, |&(id, _)| id) {
            let s = texts[i].1.as_str();
            if let Some(ref mut b) = buf {
                b.push_str(s);
            } else if let Some(f) = first {
                let mut b = String::with_capacity(f.len() + s.len());
                b.push_str(f);
                b.push_str(s);
                buf = Some(b);
            } else {
                first = Some(s);
            }
        }
        c = nodes[c as usize].next_sibling;
    }
    match (&buf, first) {
        (Some(b), _) => !b.contains("</"),
        (None, Some(f)) => !f.contains("</"),
        (None, None) => true,
    }
}

const NONE: u32 = u32::MAX;

struct Node {
    name: Option<QualName>,
    parent: u32,
    first_child: u32,
    last_child: u32,
    prev_sibling: u32,
    next_sibling: u32,
    /// The contents fragment of a `<template>` (`NONE` when not a template).
    template: u32,
    mathml_annotation_xml_integration_point: bool,
}

impl Default for Node {
    fn default() -> Self {
        Node {
            name: None,
            parent: NONE,
            first_child: NONE,
            last_child: NONE,
            prev_sibling: NONE,
            next_sibling: NONE,
            template: NONE,
            mathml_annotation_xml_integration_point: false,
        }
    }
}

/// An intrusive arena tree (no per-node `Vec` or `Rc` allocations) that keeps only what the check
/// needs: element names, nesting, and (when `keep_style_text` is set) text directly inside
/// `<style>` elements.
struct Tree {
    nodes: RefCell<Vec<Node>>,
    /// Text attached directly to `<style>` elements, keyed by text-node id in ascending order.
    texts: RefCell<Vec<(u32, String)>>,
    keep_style_text: bool,
}

impl Tree {
    fn new(keep_style_text: bool, capacity: usize) -> Self {
        let mut nodes = Vec::with_capacity(capacity.max(1));
        nodes.push(Node::default()); // 0: the document
        Tree {
            nodes: RefCell::new(nodes),
            texts: RefCell::new(Vec::new()),
            keep_style_text,
        }
    }
}

#[derive(Clone)]
struct Handle {
    id: u32,
    name: Option<QualName>,
}

fn is(nodes: &[Node], id: u32, local: &LocalName) -> bool {
    nodes[id as usize]
        .name
        .as_ref()
        .is_some_and(|q| q.ns == ns!(html) && q.local == *local)
}

fn child(nodes: &[Node], parent: u32, local: LocalName) -> Option<u32> {
    let mut c = nodes[parent as usize].first_child;
    while c != NONE {
        if is(nodes, c, &local) {
            return Some(c);
        }
        c = nodes[c as usize].next_sibling;
    }
    None
}

struct ElementChildren<'a> {
    nodes: &'a [Node],
    curr: u32,
}

impl<'a> Iterator for ElementChildren<'a> {
    type Item = &'a LocalName;
    fn next(&mut self) -> Option<Self::Item> {
        while self.curr != NONE {
            let n = &self.nodes[self.curr as usize];
            self.curr = n.next_sibling;
            if let Some(ref q) = n.name {
                return Some(&q.local);
            }
        }
        None
    }
}

fn element_children(nodes: &[Node], parent: u32) -> ElementChildren<'_> {
    ElementChildren {
        nodes,
        curr: nodes[parent as usize].first_child,
    }
}

/// The elements below `root` (template contents included), without recursion: nesting depth is
/// the input's.
fn elements(nodes: &[Node], root: u32) -> Elements {
    let mut out = Vec::with_capacity(nodes.len().saturating_sub(2));
    let mut stack: Vec<(u32, usize)> = Vec::with_capacity(64);
    let push_children = |stack: &mut Vec<(u32, usize)>, id: u32, depth: usize| {
        let n = &nodes[id as usize];
        if n.template != NONE {
            stack.push((n.template, depth));
        }
        let mut c = n.last_child;
        while c != NONE {
            stack.push((c, depth));
            c = nodes[c as usize].prev_sibling;
        }
    };
    push_children(&mut stack, root, 0);
    while let Some((id, depth)) = stack.pop() {
        if let Some(name) = &nodes[id as usize].name {
            out.push((depth, name.clone()));
        }
        push_children(&mut stack, id, depth + 1);
    }
    out
}

/// Non-allocating equivalent of `elements(nodes, root) == *expected`.
fn elements_eq(nodes: &[Node], root: u32, expected: &[(usize, QualName)]) -> bool {
    let mut idx = 0usize;
    let mut stack: Vec<(u32, usize)> = Vec::with_capacity(64);
    let push_children = |stack: &mut Vec<(u32, usize)>, id: u32, depth: usize| {
        let n = &nodes[id as usize];
        if n.template != NONE {
            stack.push((n.template, depth));
        }
        let mut c = n.last_child;
        while c != NONE {
            stack.push((c, depth));
            c = nodes[c as usize].prev_sibling;
        }
    };
    push_children(&mut stack, root, 0);
    while let Some((id, depth)) = stack.pop() {
        if let Some(name) = &nodes[id as usize].name {
            match expected.get(idx) {
                Some((exp_depth, exp_name)) if *exp_depth == depth && *exp_name == *name => {
                    idx += 1;
                }
                _ => return false,
            }
        }
        push_children(&mut stack, id, depth + 1);
    }
    idx == expected.len()
}

impl Tree {
    fn new_node(&self, node: Node) -> Handle {
        let mut nodes = self.nodes.borrow_mut();
        let name = node.name.clone();
        let id = u32::try_from(nodes.len()).expect("node count exceeds u32");
        assert!(id != NONE, "node count exceeds u32");
        nodes.push(node);
        Handle { id, name }
    }

    fn detach(nodes: &mut [Node], id: u32) {
        let p = nodes[id as usize].parent;
        if p == NONE {
            return;
        }
        let prev = nodes[id as usize].prev_sibling;
        let next = nodes[id as usize].next_sibling;
        if prev != NONE {
            nodes[prev as usize].next_sibling = next;
        } else {
            nodes[p as usize].first_child = next;
        }
        if next != NONE {
            nodes[next as usize].prev_sibling = prev;
        } else {
            nodes[p as usize].last_child = prev;
        }
        nodes[id as usize].parent = NONE;
        nodes[id as usize].prev_sibling = NONE;
        nodes[id as usize].next_sibling = NONE;
    }

    fn append_child(nodes: &mut [Node], parent: u32, id: u32) {
        let last = nodes[parent as usize].last_child;
        nodes[id as usize].parent = parent;
        nodes[id as usize].prev_sibling = last;
        nodes[id as usize].next_sibling = NONE;
        if last != NONE {
            nodes[last as usize].next_sibling = id;
        } else {
            nodes[parent as usize].first_child = id;
        }
        nodes[parent as usize].last_child = id;
    }

    fn insert_before(nodes: &mut [Node], parent: u32, sibling: u32, id: u32) {
        let prev = nodes[sibling as usize].prev_sibling;
        nodes[id as usize].parent = parent;
        nodes[id as usize].prev_sibling = prev;
        nodes[id as usize].next_sibling = sibling;
        nodes[sibling as usize].prev_sibling = id;
        if prev != NONE {
            nodes[prev as usize].next_sibling = id;
        } else {
            nodes[parent as usize].first_child = id;
        }
    }

    /// Inserts `child` into `parent` before `before` (at the end when `NONE`).
    fn insert(&self, parent: u32, before: u32, child: NodeOrText<Handle>) {
        let mut nodes = self.nodes.borrow_mut();
        let id = match child {
            NodeOrText::AppendNode(h) => {
                if h.id == before {
                    return;
                }
                Self::detach(&mut nodes, h.id);
                h.id
            }
            NodeOrText::AppendText(t) => {
                if !self.keep_style_text || !is_style(nodes[parent as usize].name.as_ref()) {
                    return;
                }
                // Coalesce adjacent text appended to `<style>` so chunked RAWTEXT does not
                // allocate a Node + String per chunk.
                let mut texts = self.texts.borrow_mut();
                if before == NONE {
                    let last_child = nodes[parent as usize].last_child;
                    if last_child != NONE
                        && let Some((last_id, existing)) = texts.last_mut()
                        && *last_id == last_child
                    {
                        existing.push_str(&t);
                        return;
                    }
                }
                let id = u32::try_from(nodes.len()).expect("node count exceeds u32");
                assert!(id != NONE, "node count exceeds u32");
                nodes.push(Node::default());
                texts.push((id, t.to_string()));
                id
            }
        };
        if before == NONE {
            Self::append_child(&mut nodes, parent, id);
        } else {
            Self::insert_before(&mut nodes, parent, before, id);
        }
    }
}

impl TreeSink for Tree {
    type Handle = Handle;
    type Output = Self;
    type ElemName<'a> = &'a QualName;

    fn finish(self) -> Self {
        self
    }

    fn parse_error(&self, _msg: Cow<'static, str>) {}

    fn get_document(&self) -> Handle {
        Handle { id: 0, name: None }
    }

    fn elem_name<'a>(&'a self, target: &'a Handle) -> &'a QualName {
        target
            .name
            .as_ref()
            .expect("the tree builder names elements only")
    }

    fn create_element(&self, name: QualName, _: Vec<Attribute>, flags: ElementFlags) -> Handle {
        let template = if flags.template {
            self.new_node(Node::default()).id
        } else {
            NONE
        };
        self.new_node(Node {
            name: Some(name),
            template,
            mathml_annotation_xml_integration_point: flags.mathml_annotation_xml_integration_point,
            ..Node::default()
        })
    }

    fn create_comment(&self, _: StrTendril) -> Handle {
        self.new_node(Node::default())
    }

    fn create_pi(&self, _: StrTendril, _: StrTendril) -> Handle {
        self.new_node(Node::default())
    }

    fn append(&self, parent: &Handle, child: NodeOrText<Handle>) {
        if matches!(child, NodeOrText::AppendText(_))
            && (!self.keep_style_text || !is_style(parent.name.as_ref()))
        {
            return;
        }
        self.insert(parent.id, NONE, child);
    }

    fn append_based_on_parent_node(
        &self,
        element: &Handle,
        prev_element: &Handle,
        child: NodeOrText<Handle>,
    ) {
        if matches!(child, NodeOrText::AppendText(_)) && !self.keep_style_text {
            return;
        }
        if self.nodes.borrow()[element.id as usize].parent != NONE {
            self.append_before_sibling(element, child);
        } else {
            self.append(prev_element, child);
        }
    }

    fn append_doctype_to_document(&self, _: StrTendril, _: StrTendril, _: StrTendril) {
        let doctype = self.new_node(Node::default());
        self.append(&self.get_document(), NodeOrText::AppendNode(doctype));
    }

    fn get_template_contents(&self, target: &Handle) -> Handle {
        let id = self.nodes.borrow()[target.id as usize].template;
        assert!(id != NONE, "the tree builder asks templates only");
        Handle { id, name: None }
    }

    fn same_node(&self, x: &Handle, y: &Handle) -> bool {
        x.id == y.id
    }

    fn set_quirks_mode(&self, _: QuirksMode) {}

    fn append_before_sibling(&self, sibling: &Handle, new_node: NodeOrText<Handle>) {
        if matches!(new_node, NodeOrText::AppendText(_)) && !self.keep_style_text {
            return;
        }
        let parent = {
            let nodes = self.nodes.borrow();
            let parent = nodes[sibling.id as usize].parent;
            assert!(
                parent != NONE,
                "the tree builder inserts before attached nodes only"
            );
            if matches!(new_node, NodeOrText::AppendText(_))
                && !is_style(nodes[parent as usize].name.as_ref())
            {
                return;
            }
            parent
        };
        self.insert(parent, sibling.id, new_node);
    }

    fn add_attrs_if_missing(&self, _: &Handle, _: Vec<Attribute>) {}

    fn remove_from_parent(&self, target: &Handle) {
        Self::detach(&mut self.nodes.borrow_mut(), target.id);
    }

    fn reparent_children(&self, node: &Handle, new_parent: &Handle) {
        if node.id == new_parent.id {
            return;
        }
        let mut nodes = self.nodes.borrow_mut();
        let first = nodes[node.id as usize].first_child;
        if first == NONE {
            return;
        }
        let last = nodes[node.id as usize].last_child;
        nodes[node.id as usize].first_child = NONE;
        nodes[node.id as usize].last_child = NONE;
        let mut c = first;
        while c != NONE {
            nodes[c as usize].parent = new_parent.id;
            c = nodes[c as usize].next_sibling;
        }
        let np_last = nodes[new_parent.id as usize].last_child;
        if np_last != NONE {
            nodes[np_last as usize].next_sibling = first;
            nodes[first as usize].prev_sibling = np_last;
        } else {
            nodes[new_parent.id as usize].first_child = first;
        }
        nodes[new_parent.id as usize].last_child = last;
    }

    fn is_mathml_annotation_xml_integration_point(&self, handle: &Handle) -> bool {
        self.nodes.borrow()[handle.id as usize].mathml_annotation_xml_integration_point
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FRAME: &str = "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><style>a{}</style></head><body class=\"gx-body\">";

    fn doc(body: &str) -> String {
        format!("{FRAME}{body}</body></html>")
    }

    #[test]
    fn the_frame_around_the_same_elements_holds() {
        let body = "<p>a<b>b</b></p><table><tr><td>c</td></tr></table><style>p{color:red}</style>";
        assert!(holds(&expected(body), &doc(body)));
    }

    #[test]
    fn markup_out_of_a_style_element_fails() {
        let ammonia = "<style>a{font-family:\"\\3c/style\\3e\\3cscript\\3e\"}</style><p>x</p>";
        let printed = "<style>a{font-family:\"</style><script>\"}</style><p>x</p>";
        assert!(!holds(&expected(ammonia), &doc(printed)));
    }

    #[test]
    fn a_style_text_with_an_end_tag_opener_fails() {
        let body = "<style>a{b:c}</style><p>x</p>";
        assert!(holds(&expected(body), &doc(body)));
        let odd = "<style>a{b:\"</p>\"}</style><p>x</p>";
        assert!(!holds(&expected(odd), &doc(odd)));
    }

    #[test]
    fn other_elements_in_the_frame_fail() {
        let body = "<p>x</p>";
        let e = expected(body);
        assert!(!holds(&e, &doc("<p>x</p><p>y</p>")));
        assert!(!holds(&e, &doc("<p><b>x</b></p>")));
        assert!(!holds(&e, &doc("<div>x</div>")));
        let head = "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><base href=\"https://e.test/\"></head><body><p>x</p></body></html>";
        assert!(!holds(&e, head));
        assert!(!holds(&e, "<p>x</p>"));
    }

    #[test]
    fn nesting_counts_not_only_order() {
        let e = expected("<div><p>x</p></div><p>y</p>");
        assert!(!holds(&e, &doc("<div><p>x</p><p>y</p></div>")));
    }

    #[test]
    fn deep_nesting_does_not_recurse() {
        let body = "<div>".repeat(10_000);
        let e = expected(&body);
        assert_eq!(e.len(), 10_000);
        assert!(holds(&e, &doc(&body)));
    }

    #[test]
    fn style_smuggling_in_head_and_svg_comments_fails() {
        let e = expected("<p>x</p>");
        // `</` inside a `<head><style>` text node fails even when body elements match.
        let bad_head = "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><style>a{b:\"</p>\"}</style></head><body class=\"gx-body\"><p>x</p></body></html>";
        assert!(!holds(&e, bad_head));
        // Multi-chunk `<style>` text (`<` and `/` split across a comment in foreign `<svg><style>`).
        let svg_split = "<svg><style>a{b:\"<<!---->/x\"}</style></svg>";
        assert!(!holds(&expected(svg_split), &doc(svg_split)));
        // Long style sheet with chunked RAWTEXT ending in `</` still caught.
        let long_bad = format!(
            "<style>{}</style><p>x</p>",
            "a{color:red}".repeat(2000) + "/*</x*/"
        );
        assert!(!holds(&expected(&long_bad), &doc(&long_bad)));
    }

    #[test]
    fn template_foster_parenting_and_adoption_agency_are_verified() {
        // Template contents are walked and compared (including depth).
        let tmpl = "<template><div><span>hi</span></div></template><p>ok</p>";
        let e = expected(tmpl);
        assert!(holds(&e, &doc(tmpl)));
        assert!(!holds(
            &e,
            &doc("<template><div><b>hi</b></div></template><p>ok</p>")
        ));
        assert!(!holds(&e, &doc("<div><span>hi</span></div><p>ok</p>")));

        // Foster-parented text and elements inside `<table>` (exercises append_based_on_parent_node
        // and append_before_sibling with both text and element nodes).
        let foster = "<table>fostered text<b>bold</b><tr><td>cell</td></tr></table>";
        let ef = expected(foster);
        assert!(holds(&ef, &doc(foster)));
        assert!(!holds(
            &ef,
            &doc("<table>fostered text<i>bold</i><tr><td>cell</td></tr></table>")
        ));

        // Adoption agency (`reparent_children` for misnested formatting elements).
        let misnested = "<b><p>one</b>two</p>";
        let em = expected(misnested);
        assert!(holds(&em, &doc(misnested)));
        assert!(!holds(&em, &doc("<b><p>one</p></b><p>two</p>")));
    }
}
