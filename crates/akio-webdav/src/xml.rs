//! A small namespace-aware XML reader and writer, enough for WebDAV's request and response
//! bodies (RFC 4918 section 14) and for dead property values.
//!
//! The reader takes UTF-8 and resolves every element and attribute name to its namespace URI.
//! It refuses document type declarations (so no entity can expand), undeclared prefixes,
//! mismatched tags, duplicate attributes and nesting deeper than [`MAX_DEPTH`].

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::fmt::{self, Write as _};

/// The deepest element nesting [`parse`] accepts.
pub(crate) const MAX_DEPTH: usize = 64;

/// The most attributes (including namespace declarations) one element may carry.
pub(crate) const MAX_ATTRS: usize = 128;

/// The namespace of WebDAV's own elements.
pub(crate) const DAV: &str = "DAV:";

const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";

/// An expanded name: a namespace URI (empty for none) and a local name.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct Name {
    /// The namespace URI, `""` for none.
    pub(crate) ns: String,
    /// The local name.
    pub(crate) local: String,
}

impl Name {
    /// A name in namespace `ns`.
    pub(crate) fn new(ns: impl Into<String>, local: impl Into<String>) -> Name {
        Name {
            ns: ns.into(),
            local: local.into(),
        }
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{{{}}}{}", self.ns, self.local)
    }
}

/// A child of an element.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Node {
    /// A child element.
    Element(Element),
    /// Character data (entities and CDATA sections resolved).
    Text(String),
}

/// An element: its expanded name, attributes and children.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Element {
    /// The element's name.
    pub(crate) name: Name,
    /// Attributes other than namespace declarations, in document order.
    pub(crate) attrs: Vec<(Name, String)>,
    /// Children, adjacent text merged.
    pub(crate) children: Vec<Node>,
}

impl Element {
    /// An element without attributes or children.
    pub(crate) fn new(name: Name) -> Element {
        Element {
            name,
            attrs: Vec::new(),
            children: Vec::new(),
        }
    }

    /// Whether this element is `{ns}local`.
    pub(crate) fn is(&self, ns: &str, local: &str) -> bool {
        self.name.ns == ns && self.name.local == local
    }

    /// The child elements, in order.
    pub(crate) fn elements(&self) -> impl Iterator<Item = &Element> {
        self.children.iter().filter_map(|n| match n {
            Node::Element(e) => Some(e),
            Node::Text(_) => None,
        })
    }

    /// The first child element named `{ns}local`.
    pub(crate) fn child(&self, ns: &str, local: &str) -> Option<&Element> {
        self.elements().find(|e| e.is(ns, local))
    }

    /// The concatenated character data of the element and all its descendants.
    pub(crate) fn text_deep(&self) -> String {
        let mut s = String::new();
        fn walk(e: &Element, s: &mut String) {
            for n in &e.children {
                match n {
                    Node::Text(t) => s.push_str(t),
                    Node::Element(c) => walk(c, s),
                }
            }
        }
        walk(self, &mut s);
        s
    }

    /// The concatenated character data of the element's direct children.
    #[cfg(test)]
    pub(crate) fn text(&self) -> String {
        let mut s = String::new();
        for n in &self.children {
            if let Node::Text(t) = n {
                s.push_str(t);
            }
        }
        s
    }

    /// The element written out as a self-contained fragment: its namespace declared on it,
    /// as every other namespace is on the element that first uses it.
    pub(crate) fn to_xml(&self) -> String {
        let mut out = String::new();
        write_element(&mut out, self, "");
        out
    }
}

/// Why a document was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct XmlError {
    /// The byte offset where reading stopped.
    pub(crate) offset: usize,
    /// What was wrong there.
    pub(crate) msg: &'static str,
}

impl fmt::Display for XmlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "xml: {} at byte {}", self.msg, self.offset)
    }
}

impl std::error::Error for XmlError {}

/// Parses a whole document and returns its root element.
pub(crate) fn parse(input: &[u8]) -> Result<Element, XmlError> {
    let s = std::str::from_utf8(input).map_err(|e| XmlError {
        offset: e.valid_up_to(),
        msg: "not UTF-8",
    })?;
    let s = s.strip_prefix('\u{feff}').unwrap_or(s);
    let mut p = Parser {
        s,
        i: 0,
        scopes: HashMap::new(),
        scope_undo: Vec::new(),
    };
    p.misc()?;
    if !p.rest().starts_with('<') {
        return Err(p.err("no root element"));
    }
    let root = p.element(0)?;
    p.misc()?;
    if p.i != p.s.len() {
        return Err(p.err("content after the root element"));
    }
    Ok(root)
}

struct Parser<'a> {
    s: &'a str,
    i: usize,
    /// In-scope namespace declarations, keyed by prefix (`""` is the default), innermost last.
    scopes: HashMap<String, Vec<String>>,
    /// Prefixes pushed onto `scopes`, truncated back to a mark when leaving an element.
    scope_undo: Vec<String>,
}

fn is_name_stop(c: char) -> bool {
    c.is_ascii_whitespace() || matches!(c, '<' | '>' | '/' | '=' | '&' | '"' | '\'' | '!' | '?')
}

impl Parser<'_> {
    fn rest(&self) -> &str {
        &self.s[self.i..]
    }

    fn err(&self, msg: &'static str) -> XmlError {
        XmlError {
            offset: self.i,
            msg,
        }
    }

    fn skip_ws(&mut self) {
        let r = self.rest();
        let t = r.trim_start_matches([' ', '\t', '\r', '\n']);
        self.i += r.len() - t.len();
    }

    fn eat(&mut self, lit: &str) -> bool {
        if self.rest().starts_with(lit) {
            self.i += lit.len();
            true
        } else {
            false
        }
    }

    /// Skips to just past `end`.
    fn skip_past(&mut self, end: &str, msg: &'static str) -> Result<&str, XmlError> {
        let r = self.rest();
        let Some(at) = r.find(end) else {
            return Err(self.err(msg));
        };
        let start = self.i;
        self.i += at + end.len();
        Ok(&self.s[start..start + at])
    }

    /// Whitespace, comments and processing instructions (the XML declaration among them).
    fn misc(&mut self) -> Result<(), XmlError> {
        loop {
            self.skip_ws();
            if self.eat("<!--") {
                self.skip_past("-->", "unterminated comment")?;
            } else if self.rest().starts_with("<!") {
                return Err(self.err("document type declarations are not accepted"));
            } else if self.eat("<?") {
                self.skip_past("?>", "unterminated processing instruction")?;
            } else {
                return Ok(());
            }
        }
    }

    fn name(&mut self) -> Result<&str, XmlError> {
        let r = self.rest();
        let end = r.find(is_name_stop).unwrap_or(r.len());
        if end == 0 {
            return Err(self.err("expected a name"));
        }
        let start = self.i;
        self.i += end;
        Ok(&self.s[start..start + end])
    }

    fn resolve(&self, prefix: &str) -> Option<&str> {
        if prefix == "xml" {
            return Some(XML_NS);
        }
        self.scopes
            .get(prefix)
            .and_then(|stack| stack.last())
            .map(String::as_str)
    }

    fn push_scope(&mut self, prefix: String, uri: String) {
        self.scopes.entry(prefix.clone()).or_default().push(uri);
        self.scope_undo.push(prefix);
    }

    fn pop_scopes(&mut self, mark: usize) {
        while self.scope_undo.len() > mark {
            if let Some(p) = self.scope_undo.pop() {
                if let Some(stack) = self.scopes.get_mut(&p) {
                    stack.pop();
                    if stack.is_empty() {
                        self.scopes.remove(&p);
                    }
                }
            }
        }
    }

    fn element(&mut self, depth: usize) -> Result<Element, XmlError> {
        if depth >= MAX_DEPTH {
            return Err(self.err("nested too deep"));
        }
        let start = self.i;
        self.i += 1; // '<'
        let qname = self.name()?.to_owned();
        let mut raw: Vec<(String, String)> = Vec::new();
        let empty;
        loop {
            let before = self.i;
            self.skip_ws();
            if self.eat("/>") {
                empty = true;
                break;
            }
            if self.eat(">") {
                empty = false;
                break;
            }
            if self.i == before {
                return Err(self.err("expected whitespace before an attribute"));
            }
            if raw.len() >= MAX_ATTRS {
                return Err(self.err("too many attributes"));
            }
            let an = self.name()?.to_owned();
            self.skip_ws();
            if !self.eat("=") {
                return Err(self.err("expected '='"));
            }
            self.skip_ws();
            let Some(q @ ('"' | '\'')) = self.rest().chars().next() else {
                return Err(self.err("expected a quoted value"));
            };
            self.i += 1;
            let r = self.rest();
            let Some(end) = r.find(q) else {
                return Err(self.err("unterminated attribute value"));
            };
            let v = &r[..end];
            if v.contains('<') {
                return Err(self.err("'<' in an attribute value"));
            }
            let v = unescape(v).ok_or_else(|| self.err("bad entity reference"))?;
            self.i += end + 1;
            raw.push((an, v));
        }
        let mark = self.scope_undo.len();
        let mut attrs_raw = Vec::new();
        for (n, v) in raw {
            if n == "xmlns" {
                self.push_scope(String::new(), v);
            } else if let Some(p) = n.strip_prefix("xmlns:") {
                if v.is_empty() || p.is_empty() {
                    self.pop_scopes(mark);
                    return Err(XmlError {
                        offset: start,
                        msg: "bad namespace declaration",
                    });
                }
                self.push_scope(p.to_owned(), v);
            } else {
                attrs_raw.push((n, v));
            }
        }
        let result = self.finish_element(start, &qname, attrs_raw, empty, depth);
        self.pop_scopes(mark);
        result
    }

    fn expand(&self, qname: &str, is_attr: bool, at: usize) -> Result<Name, XmlError> {
        let bad = |msg| XmlError { offset: at, msg };
        match qname.split_once(':') {
            Some((p, l)) => {
                if p.is_empty() || l.is_empty() || l.contains(':') {
                    return Err(bad("bad qualified name"));
                }
                let ns = self.resolve(p).ok_or_else(|| bad("undeclared prefix"))?;
                Ok(Name::new(ns, l))
            }
            None if is_attr => Ok(Name::new("", qname)),
            None => Ok(Name::new(self.resolve("").unwrap_or(""), qname)),
        }
    }

    fn finish_element(
        &mut self,
        start: usize,
        qname: &str,
        attrs_raw: Vec<(String, String)>,
        empty: bool,
        depth: usize,
    ) -> Result<Element, XmlError> {
        let name = self.expand(qname, false, start)?;
        let mut attrs: Vec<(Name, String)> = Vec::with_capacity(attrs_raw.len());
        let mut seen: HashSet<Name> = HashSet::with_capacity(attrs_raw.len());
        for (n, v) in attrs_raw {
            let an = self.expand(&n, true, start)?;
            if !seen.insert(an.clone()) {
                return Err(XmlError {
                    offset: start,
                    msg: "duplicate attribute",
                });
            }
            attrs.push((an, v));
        }
        let mut el = Element {
            name,
            attrs,
            children: Vec::new(),
        };
        if empty {
            return Ok(el);
        }
        loop {
            if self.eat("</") {
                let close = self.name()?;
                if close != qname {
                    return Err(self.err("mismatched end tag"));
                }
                self.skip_ws();
                if !self.eat(">") {
                    return Err(self.err("expected '>'"));
                }
                return Ok(el);
            }
            if self.eat("<!--") {
                self.skip_past("-->", "unterminated comment")?;
            } else if self.eat("<![CDATA[") {
                let t = self
                    .skip_past("]]>", "unterminated CDATA section")?
                    .to_owned();
                push_text(&mut el, &t);
            } else if self.rest().starts_with("<!") {
                return Err(self.err("markup declarations are not accepted"));
            } else if self.eat("<?") {
                self.skip_past("?>", "unterminated processing instruction")?;
            } else if self.rest().starts_with('<') {
                let child = self.element(depth + 1)?;
                el.children.push(Node::Element(child));
            } else if self.rest().is_empty() {
                return Err(self.err("unterminated element"));
            } else {
                let r = self.rest();
                let end = r.find('<').unwrap_or(r.len());
                let t = unescape(&r[..end]).ok_or_else(|| self.err("bad entity reference"))?;
                self.i += end;
                push_text(&mut el, &t);
            }
        }
    }
}

fn push_text(el: &mut Element, t: &str) {
    if let Some(Node::Text(prev)) = el.children.last_mut() {
        prev.push_str(t);
    } else {
        el.children.push(Node::Text(t.to_owned()));
    }
}

/// Resolves the predefined entities and character references; `None` for anything else.
fn unescape(s: &str) -> Option<String> {
    if !s.contains('&') {
        return Some(s.to_owned());
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at + 1..];
        let end = rest.find(';')?;
        let ent = &rest[..end];
        rest = &rest[end + 1..];
        let c = match ent {
            "lt" => '<',
            "gt" => '>',
            "amp" => '&',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let code = if let Some(h) = ent.strip_prefix("#x") {
                    u32::from_str_radix(h, 16).ok()?
                } else {
                    ent.strip_prefix('#')?.parse().ok()?
                };
                let c = char::from_u32(code)?;
                if c == '\0' {
                    return None;
                }
                c
            }
        };
        out.push(c);
    }
    out.push_str(rest);
    Some(out)
}

/// Escapes text for an element's content or a double-quoted attribute value.
pub(crate) fn escape(s: &str) -> std::borrow::Cow<'_, str> {
    if !s.contains(['<', '>', '&', '"', '\r']) {
        return std::borrow::Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\r' => out.push_str("&#13;"),
            _ => out.push(c),
        }
    }
    std::borrow::Cow::Owned(out)
}

/// Writes `el` with `default_ns` the default namespace in scope where it goes. Element names
/// use the default namespace (declared where it changes); attribute names in a namespace get
/// a prefix declared on their element.
pub(crate) fn write_element(out: &mut String, el: &Element, default_ns: &str) {
    out.push('<');
    out.push_str(&el.name.local);
    if el.name.ns != default_ns {
        out.push_str(" xmlns=\"");
        out.push_str(&escape(&el.name.ns));
        out.push('"');
    }
    let mut prefixes: HashMap<&str, usize> = HashMap::new();
    for (n, v) in &el.attrs {
        out.push(' ');
        if !n.ns.is_empty() {
            let next = prefixes.len();
            let i = match prefixes.entry(n.ns.as_str()) {
                Entry::Occupied(e) => *e.get(),
                Entry::Vacant(e) => {
                    e.insert(next);
                    let _ = write!(out, "xmlns:a{next}=\"{}\" ", escape(&n.ns));
                    next
                }
            };
            let _ = write!(out, "a{i}:");
        }
        out.push_str(&n.local);
        out.push_str("=\"");
        out.push_str(&escape(v));
        out.push('"');
    }
    if el.children.is_empty() {
        out.push_str("/>");
        return;
    }
    out.push('>');
    for c in &el.children {
        match c {
            Node::Element(e) => write_element(out, e, &el.name.ns),
            Node::Text(t) => out.push_str(&escape(t)),
        }
    }
    out.push_str("</");
    out.push_str(&el.name.local);
    out.push('>');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn namespaces_resolve() {
        let doc = br#"<?xml version="1.0" encoding="utf-8" ?>
            <D:propfind xmlns:D="DAV:" xmlns="http://example.com/ns">
              <D:prop><foo/><D:getetag/><bar xmlns="">x</bar></D:prop>
            </D:propfind>"#;
        let root = parse(doc).unwrap();
        assert!(root.is(DAV, "propfind"));
        let prop = root.child(DAV, "prop").unwrap();
        let names: Vec<String> = prop.elements().map(|e| e.name.to_string()).collect();
        assert_eq!(
            names,
            ["{http://example.com/ns}foo", "{DAV:}getetag", "{}bar"]
        );
        assert_eq!(prop.child("", "bar").unwrap().text(), "x");
    }

    #[test]
    fn text_entities_cdata_and_comments() {
        let root = parse(b"<a>x &lt;&#65;&#x42;&amp;<!-- c --><![CDATA[<y>]]>z</a>").unwrap();
        assert_eq!(root.text(), "x <AB&<y>z");
        assert_eq!(root.children.len(), 1);
    }

    #[test]
    fn attributes() {
        let root = parse(br#"<a xmlns:p="urn:p" p:x='1' y="&quot;2&quot;"/>"#).unwrap();
        assert_eq!(
            root.attrs,
            vec![
                (Name::new("urn:p", "x"), "1".to_owned()),
                (Name::new("", "y"), "\"2\"".to_owned())
            ]
        );
    }

    #[test]
    fn refuses_bad_documents() {
        for doc in [
            &b""[..],
            b"<a>",
            b"<a></b>",
            b"<p:a/>",
            b"<a/><b/>",
            b"<!DOCTYPE a [<!ENTITY x \"y\">]><a>&x;</a>",
            b"<a>&unknown;</a>",
            b"<a x='1' x='2'/>",
            b"<a xmlns:p='urn:1' xmlns:q='urn:1' p:x='1' q:x='2'/>",
            b"<a x='<'/>",
            b"<a>&#0;</a>",
            b"\xff<a/>",
            b"<a xmlns:p=''/>",
            b"<a x='1'y='2'/>",
        ] {
            assert!(parse(doc).is_err(), "{:?}", String::from_utf8_lossy(doc));
        }
    }

    #[test]
    fn depth_is_bounded() {
        let ok = format!("{}{}", "<a>".repeat(MAX_DEPTH), "</a>".repeat(MAX_DEPTH));
        assert!(parse(ok.as_bytes()).is_ok());
        let deep = format!(
            "{}{}",
            "<a>".repeat(MAX_DEPTH + 1),
            "</a>".repeat(MAX_DEPTH + 1)
        );
        assert_eq!(parse(deep.as_bytes()).unwrap_err().msg, "nested too deep");
    }

    #[test]
    fn writes_what_it_reads() {
        let doc = br#"<x:val xmlns:x="urn:a" xmlns:y="urn:b" y:at="1&amp;2"><y:in>t&lt;</y:in><plain xmlns="">p</plain><x:e/></x:val>"#;
        let el = parse(doc).unwrap();
        let out = el.to_xml();
        assert_eq!(
            out,
            r#"<val xmlns="urn:a" xmlns:a0="urn:b" a0:at="1&amp;2"><in xmlns="urn:b">t&lt;</in><plain xmlns="">p</plain><e/></val>"#
        );
        assert_eq!(parse(out.as_bytes()).unwrap(), el);
    }

    #[test]
    fn high_unicode_round_trips() {
        let el = parse("<a xmlns=\"urn:u\">\u{10348}\u{4e2d}</a>".as_bytes()).unwrap();
        assert_eq!(parse(el.to_xml().as_bytes()).unwrap(), el);
    }

    #[test]
    fn attrs_and_namespaces_are_bounded() {
        let mut ok = String::from("<a");
        for i in 0..MAX_ATTRS {
            let _ = write!(ok, " a{i}=\"v\"");
        }
        ok.push_str("/>");
        assert_eq!(parse(ok.as_bytes()).unwrap().attrs.len(), MAX_ATTRS);

        let mut too_many = String::from("<a");
        for i in 0..=MAX_ATTRS {
            let _ = write!(too_many, " a{i}=\"v\"");
        }
        too_many.push_str("/>");
        assert_eq!(
            parse(too_many.as_bytes()).unwrap_err().msg,
            "too many attributes"
        );

        let mut too_many_ns = String::from("<a");
        for i in 0..=MAX_ATTRS {
            let _ = write!(too_many_ns, " xmlns:p{i}=\"urn:{i}\"");
        }
        too_many_ns.push_str("/>");
        assert_eq!(
            parse(too_many_ns.as_bytes()).unwrap_err().msg,
            "too many attributes"
        );
    }

    #[test]
    fn namespace_scope_shadowing_unwinds() {
        let doc = br#"<p:root xmlns:p="urn:1" xmlns="urn:d1">
            <p:inner xmlns:p="urn:2" xmlns="urn:d2"><leaf/><p:leaf/></p:inner>
            <after/><p:after/>
        </p:root>"#;
        let root = parse(doc).unwrap();
        let elems: Vec<&Element> = root.elements().collect();
        assert_eq!(elems[0].name, Name::new("urn:2", "inner"));
        let inner: Vec<&Element> = elems[0].elements().collect();
        assert_eq!(inner[0].name, Name::new("urn:d2", "leaf"));
        assert_eq!(inner[1].name, Name::new("urn:2", "leaf"));
        assert_eq!(elems[1].name, Name::new("urn:d1", "after"));
        assert_eq!(elems[2].name, Name::new("urn:1", "after"));
    }

    #[test]
    fn write_element_deduplicates_attribute_namespaces() {
        let mut el = Element::new(Name::new("urn:root", "x"));
        for i in 0..500 {
            el.attrs
                .push((Name::new(format!("urn:ns{i}"), format!("k{i}")), "v".into()));
        }
        el.attrs
            .push((Name::new("urn:ns0", "again"), "v2".into()));
        let out = el.to_xml();
        assert!(out.contains("xmlns:a0=\"urn:ns0\" a0:k0=\"v\""));
        assert!(out.contains("a0:again=\"v2\""));
        assert!(out.contains("xmlns:a499=\"urn:ns499\" a499:k499=\"v\""));
    }
}
