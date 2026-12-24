//! Path routing on a segment tree.
//!
//! Segment kinds, tried in this order at every level (with backtracking, so a dead end in a more
//! specific branch falls back to a less specific one):
//!
//! 1. static: `users`;
//! 2. partial segment: literal text and parameters in one segment, `{name}.txt`, `v{major}`,
//!    `{a}-{b:[0-9]+}` (ADR-007). Each parameter is non-empty and ends at the first occurrence of
//!    the literal text that follows it, except that a literal at the end of the segment is
//!    matched at the end (`{name}.txt` takes `a.b.txt` with `name = a.b`); a regexp parameter
//!    must also match its whole value. Two parameters must be separated by literal text. Among
//!    partial segments, more literal text is tried first, then registration order;
//! 3. regexp parameter: `{id:[0-9]+}` (chi style; the expression must match the whole segment
//!    and cannot contain `/`; `akio-regex`, linear time, with ASCII `\d \w \s`, ADR-051);
//! 4. plain parameter: `:id` or `{id}` (one non-empty segment);
//! 5. wildcard: `*rest` or `{*rest}`, last segment only, matching the rest of the path (possibly
//!    empty).
//!
//! Lookup does not allocate: parameters are byte ranges into the request path kept in a small
//! inline buffer, and their names are interned when the route is built (dispatch copies a
//! reference, not a shared count). Values are percent-decoded once, when
//! a route is dispatched, and only if they contain an escape ([`Context::param`]); the raw text
//! stays available ([`Context::param_raw`]).

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex, OnceLock},
};

use crate::{
    context::{BodyMode, Context, Middleware, Service},
    message::{Method, Request, Response, percent_decode},
};

/// Parameter positions kept inline before spilling to the heap.
const INLINE: usize = 6;

/// Byte ranges of parameter values in the request path: a tiny small-vector.
///
/// Up to `INLINE` ranges whose end fits in `u16` stay inline; longer paths or further
/// parameters spill lazily into a boxed `Vec<(u32, u32)>` (ADR-233).
#[derive(Clone, Default, Debug)]
pub(crate) struct Ranges {
    inline: [(u16, u16); INLINE],
    // Boxed so the common unspilled `Ranges` carries 8 bytes on the stack, not 24 (ADR-233).
    #[allow(clippy::box_collection)]
    spill: Option<Box<Vec<(u32, u32)>>>,
    len: u16,
    /// Number of leading entries kept in `inline` (`0..=INLINE`); indices `inline_len..len`
    /// live in `spill`.
    inline_len: u8,
}

impl Ranges {
    fn push(&mut self, start: usize, end: usize) {
        let idx = self.len as usize;
        if idx == self.inline_len as usize
            && (self.inline_len as usize) < INLINE
            && u16::try_from(end).is_ok()
        {
            self.inline[idx] = (start as u16, end as u16);
            self.inline_len += 1;
        } else {
            self.spill
                .get_or_insert_with(|| Box::new(Vec::new()))
                .push((start as u32, end as u32));
        }
        self.len += 1;
    }

    fn truncate(&mut self, n: usize) {
        let n = n.min(self.len as usize);
        let il = self.inline_len as usize;
        if n <= il {
            self.inline_len = n as u8;
            if let Some(s) = &mut self.spill {
                s.clear();
            }
        } else if let Some(s) = &mut self.spill {
            s.truncate(n - il);
        }
        self.len = n as u16;
    }

    fn len(&self) -> usize {
        self.len as usize
    }

    fn get(&self, i: usize) -> std::ops::Range<usize> {
        let il = self.inline_len as usize;
        if i < il {
            let (a, b) = self.inline[i];
            usize::from(a)..usize::from(b)
        } else {
            let (a, b) = self.spill.as_deref().expect("spilled parameter range")[i - il];
            a as usize..b as usize
        }
    }
}

/// Parameter name lists, interned: each distinct list is allocated once per process and lives
/// as long as it, so a dispatched request refers to its route's names without touching a
/// reference count shared by every thread. Bounded by the distinct lists routes declare.
/// A registered route as metrics and spans label it: its method and its pattern as written
/// (`/users/:id`, not the request path), so the label set is bounded by the routes. One per
/// distinct method and pattern for the life of the process ([`Context::route`]).
#[derive(Debug, PartialEq, Eq, Hash)]
pub struct RouteInfo {
    method: Method,
    pattern: Box<str>,
    id: u64,
}

impl RouteInfo {
    /// The method the route was registered for (a `HEAD` request served by a `GET` route
    /// reports `GET`).
    pub fn method(&self) -> &Method {
        &self.method
    }

    /// The path pattern as registered (with a [`Router::nest`] prefix).
    pub fn pattern(&self) -> &str {
        &self.pattern
    }

    /// A process-unique number for this method and pattern.
    pub fn id(&self) -> u64 {
        self.id
    }
}

/// The interned [`RouteInfo`] of `method path`: registering the same route again (another
/// router, `layer`) returns the same one, so the leak is bounded by the distinct routes.
fn route_info(method: &Method, path: &str) -> &'static RouteInfo {
    type Key = (Method, Box<str>);
    static INFOS: OnceLock<Mutex<HashMap<Key, &'static RouteInfo>>> = OnceLock::new();
    let mut map = INFOS
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let key = (method.clone(), Box::<str>::from(path));
    if let Some(i) = map.get(&key) {
        return i;
    }
    let info: &'static RouteInfo = Box::leak(Box::new(RouteInfo {
        method: method.clone(),
        pattern: path.into(),
        id: map.len() as u64 + 1,
    }));
    map.insert(key, info);
    info
}

fn intern(names: Vec<Box<str>>) -> &'static [Box<str>] {
    if names.is_empty() {
        return &[];
    }
    static NAMES: OnceLock<Mutex<HashSet<&'static [Box<str>]>>> = OnceLock::new();
    let mut set = NAMES
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if let Some(n) = set.get(names.as_slice()) {
        return n;
    }
    let leaked: &'static [Box<str>] = Box::leak(names.into_boxed_slice());
    set.insert(leaked);
    leaked
}

/// Rare parameter state (spilled ranges past `INLINE` or past 64 KiB paths, percent-decoded
/// values, or a pinned copy of the matched path after `Context::req_mut`), boxed so common
/// routes carry 8 bytes instead of 64+ (ADR-233).
#[derive(Default)]
struct ParamsExtra {
    spill: Vec<(u32, u32)>,
    decoded: Vec<(usize, String)>,
    matched: Option<Box<str>>,
}

/// The parameters of the route a request was dispatched to.
#[derive(Default)]
pub(crate) struct Params {
    /// Empty for a route without parameters.
    names: &'static [Box<str>],
    inline: [(u16, u16); INLINE],
    extra: Option<Box<ParamsExtra>>,
    inline_len: u8,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(
    size_of::<Ranges>() == 40 && size_of::<Params>() == 56,
    "Ranges (40 B) and Params (56 B) stay compact on 64-bit targets"
);

impl Params {
    fn new(names: &'static [Box<str>], ranges: Ranges, path: &str) -> Params {
        let mut extra: Option<Box<ParamsExtra>> = ranges.spill.and_then(|s| {
            let v = *s;
            (!v.is_empty()).then(|| {
                Box::new(ParamsExtra {
                    spill: v,
                    decoded: Vec::new(),
                    matched: None,
                })
            })
        });
        let len = ranges.len as usize;
        let inline_len = ranges.inline_len;
        let inline = ranges.inline;
        let p = Params {
            names,
            inline,
            extra: None,
            inline_len,
        };
        for i in 0..len {
            let r = if i < inline_len as usize {
                let (a, b) = p.inline[i];
                usize::from(a)..usize::from(b)
            } else {
                let (a, b) = extra.as_deref().expect("spilled parameter range").spill
                    [i - inline_len as usize];
                a as usize..b as usize
            };
            let raw = &path[r];
            if raw.as_bytes().contains(&b'%') {
                if let Some(d) = percent_decode(raw) {
                    extra
                        .get_or_insert_with(|| Box::new(ParamsExtra::default()))
                        .decoded
                        .push((i, d));
                }
            }
        }
        Params { extra, ..p }
    }

    /// Keeps a copy of `path`, the one the parameters were matched in, for when the request's
    /// target changes; once, and only for a route with parameters.
    pub(crate) fn pin(&mut self, path: &str) {
        if self.names.is_empty() {
            return;
        }
        if self.extra.as_deref().is_some_and(|e| e.matched.is_some()) {
            return;
        }
        self.extra
            .get_or_insert_with(|| Box::new(ParamsExtra::default()))
            .matched = Some(path.into());
    }

    /// Moves the parameters to the heap, if there are any.
    pub(crate) fn boxed(self) -> Option<Box<Params>> {
        (!self.names.is_empty()).then(|| Box::new(self))
    }

    fn index(&self, name: &str) -> Option<usize> {
        self.names.iter().position(|n| &**n == name)
    }

    fn range(&self, i: usize) -> std::ops::Range<usize> {
        let il = self.inline_len as usize;
        if i < il {
            let (a, b) = self.inline[i];
            usize::from(a)..usize::from(b)
        } else {
            let (a, b) = self
                .extra
                .as_deref()
                .expect("spilled parameter range")
                .spill[i - il];
            a as usize..b as usize
        }
    }

    fn matched<'a>(&'a self, path: &'a str) -> &'a str {
        self.extra
            .as_deref()
            .and_then(|e| e.matched.as_deref())
            .unwrap_or(path)
    }

    /// The value of `name` as sent, from the request path `path`.
    pub(crate) fn raw<'a>(&'a self, name: &str, path: &'a str) -> Option<&'a str> {
        let i = self.index(name)?;
        self.matched(path).get(self.range(i))
    }

    /// The percent-decoded value of `name` (the raw one when it has no valid escapes).
    pub(crate) fn get<'a>(&'a self, name: &str, path: &'a str) -> Option<&'a str> {
        let i = self.index(name)?;
        if let Some(extra) = self.extra.as_deref() {
            if let Some((_, d)) = extra.decoded.iter().find(|(j, _)| *j == i) {
                return Some(d);
            }
        }
        self.matched(path).get(self.range(i))
    }
}

/// A regexp parameter's constraint: `akio-regex` matching the whole value, with ASCII
/// `\d \w \s` and `\b` (ADR-051).
#[derive(Debug)]
pub(crate) struct Matcher(akio_regex::Regex);

impl Matcher {
    /// Compiles a constraint.
    pub(crate) fn compile(src: &str) -> Result<Matcher, akio_regex::Error> {
        akio_regex::RegexBuilder::new(src)
            .whole_text(true)
            .ascii_classes(true)
            .build()
            .map(Matcher)
    }

    fn new(src: &str, path: &str) -> Matcher {
        match Matcher::compile(src) {
            Ok(m) => m,
            Err(e) => panic!("bad parameter regexp in {path}: {e}"),
        }
    }

    pub(crate) fn is_match(&self, seg: &str) -> bool {
        self.0.is_match(seg)
    }
}

struct Route {
    method: Method,
    svc: Arc<dyn Service>,
    info: &'static RouteInfo,
}

/// The routes registered for one path pattern.
struct Leaf {
    routes: Vec<Route>,
    /// Parameter names in path order (the same for every route of the leaf).
    names: &'static [Box<str>],
    /// The `Allow` value of a 405 for this path, kept up to date as routes are added.
    allow: Box<str>,
}

struct RegexChild {
    name: Box<str>,
    src: Box<str>,
    re: Matcher,
    node: Node,
}

/// One piece of a partial segment.
enum Piece {
    Lit(Box<str>),
    /// A parameter, with its regexp if it has one.
    Param(Option<Matcher>),
}

/// A partial segment (`{name}.txt`): literal text and parameters, never two parameters in a row.
struct PartialChild {
    /// The pattern without parameter names (`{}.txt`, `{:[0-9]+}-{}`): equal shapes are one child.
    shape: Box<str>,
    names: Vec<Box<str>>,
    pieces: Vec<Piece>,
    /// Bytes of literal text: more is tried first.
    lit_len: usize,
    node: Node,
}

impl PartialChild {
    /// Whether `seg` (at byte `base` of the path) matches; pushes one range per parameter onto
    /// `out`, and leaves `out` as it was when it does not match. Linear in the segment length:
    /// no backtracking inside the segment.
    fn matches(&self, seg: &str, base: usize, out: &mut Ranges) -> bool {
        let mut pieces = &self.pieces[..];
        let (mut rest, mut off) = (seg, base);
        if let Some((Piece::Lit(l), tail)) = pieces.split_first() {
            let Some(r) = rest.strip_prefix(&**l) else {
                return false;
            };
            (rest, off, pieces) = (r, off + l.len(), tail);
        }
        if let Some((Piece::Lit(l), head)) = pieces.split_last() {
            let Some(r) = rest.strip_suffix(&**l) else {
                return false;
            };
            (rest, pieces) = (r, head);
        }
        // Now parameter, literal, parameter, …, parameter.
        let mark = out.len();
        let mut i = 0;
        while i < pieces.len() {
            let Piece::Param(re) = &pieces[i] else {
                unreachable!("parameters and literals alternate")
            };
            let end = match pieces.get(i + 1) {
                Some(Piece::Lit(l)) => {
                    // Non-empty: search from the second character.
                    let first = rest.chars().next().map_or(0, char::len_utf8);
                    match rest.get(first..).and_then(|r| r.find(&**l)) {
                        Some(k) => first + k,
                        None => break,
                    }
                }
                _ => rest.len(),
            };
            let value = &rest[..end];
            if value.is_empty() || re.as_ref().is_some_and(|m| !m.is_match(value)) {
                break;
            }
            out.push(off, off + end);
            let skip = match pieces.get(i + 1) {
                Some(Piece::Lit(l)) => end + l.len(),
                _ => end,
            };
            (rest, off) = (&rest[skip..], off + skip);
            i += 2;
        }
        if i >= pieces.len() && rest.is_empty() {
            return true;
        }
        out.truncate(mark);
        false
    }
}

#[derive(Default)]
struct Node {
    statics: Vec<(Box<str>, Node)>,
    /// Partial segments, most literal text first.
    partials: Vec<PartialChild>,
    regexes: Vec<RegexChild>,
    param: Option<(Box<str>, Box<Node>)>,
    /// A trailing wildcard: matches the rest of the path (possibly empty).
    wild: Option<(Box<str>, Leaf)>,
    leaf: Option<Leaf>,
}

/// One segment of a route pattern.
enum Seg<'a> {
    Static(&'a str),
    Param(&'a str),
    Regex(&'a str, &'a str),
    Wild(&'a str),
    /// Literal text and `{…}` groups mixed in one segment.
    Partial(Vec<Part<'a>>),
}

/// A piece of a segment pattern as written.
enum Part<'a> {
    Lit(&'a str),
    /// The inside of a `{…}` group.
    Group(&'a str),
}

/// Splits `seg` into literal text and `{…}` groups. Braces inside a group nest (regexp counts
/// such as `\d{4}`); a backslash escapes the next character and braces inside `[…]` classes
/// are literal. `None` when the braces do not balance.
fn split_groups(seg: &str) -> Option<Vec<Part<'_>>> {
    let b = seg.as_bytes();
    let mut parts = Vec::new();
    let (mut i, mut lit) = (0, 0);
    while i < b.len() {
        match b[i] {
            b'{' => {
                if lit < i {
                    parts.push(Part::Lit(&seg[lit..i]));
                }
                let start = i + 1;
                let (mut depth, mut class) = (1, false);
                i += 1;
                while i < b.len() && depth > 0 {
                    match b[i] {
                        b'\\' => i += 1,
                        b'[' if !class => {
                            class = true;
                            // `]` right after `[` or `[^` is literal.
                            if b.get(i + 1) == Some(&b'^') {
                                i += 1;
                            }
                            if b.get(i + 1) == Some(&b']') {
                                i += 1;
                            }
                        }
                        b']' if class => class = false,
                        b'{' if !class => depth += 1,
                        b'}' if !class => depth -= 1,
                        _ => {}
                    }
                    i += 1;
                }
                if depth > 0 {
                    return None;
                }
                parts.push(Part::Group(&seg[start..i - 1]));
                lit = i;
            }
            b'}' => return None,
            _ => i += 1,
        }
    }
    if lit < b.len() {
        parts.push(Part::Lit(&seg[lit..]));
    }
    Some(parts)
}

fn parse_group(inner: &str) -> Seg<'_> {
    match inner.split_once(':') {
        Some((n, re)) => Seg::Regex(n, re),
        None => match inner.strip_prefix('*') {
            Some(n) => Seg::Wild(n),
            None => Seg::Param(inner),
        },
    }
}

fn parse_seg(seg: &str) -> Seg<'_> {
    if let Some(n) = seg.strip_prefix('*') {
        return Seg::Wild(n);
    }
    if let Some(n) = seg.strip_prefix(':') {
        return Seg::Param(n);
    }
    match split_groups(seg) {
        Some(mut parts) if parts.len() == 1 && matches!(parts[0], Part::Group(_)) => {
            let Some(Part::Group(inner)) = parts.pop() else {
                unreachable!()
            };
            parse_group(inner)
        }
        Some(parts) if parts.iter().any(|p| matches!(p, Part::Group(_))) => Seg::Partial(parts),
        // A whole-segment group the splitter cannot balance (a regexp with an unescaped brace
        // in an odd place) keeps its old meaning.
        None if seg.starts_with('{') && seg.ends_with('}') => parse_group(&seg[1..seg.len() - 1]),
        None => panic!("unbalanced braces in route segment {seg:?}"),
        _ => Seg::Static(seg),
    }
}

/// The next non-empty segment of `path` at or after byte `pos`, as `(start, end)`.
#[inline]
fn next_seg(path: &str, mut pos: usize) -> Option<(usize, usize)> {
    let b = path.as_bytes();
    while pos < b.len() && b[pos] == b'/' {
        pos += 1;
    }
    if pos >= b.len() {
        return None;
    }
    let end = b[pos..]
        .iter()
        .position(|&c| c == b'/')
        .map_or(b.len(), |n| pos + n);
    Some((pos, end))
}

impl PartialChild {
    fn new(parts: &[Part<'_>], path: &str) -> PartialChild {
        let (mut shape, mut names, mut pieces, mut lit_len) =
            (String::new(), Vec::new(), Vec::new(), 0);
        for p in parts {
            match p {
                Part::Lit(l) => {
                    shape.push_str(l);
                    lit_len += l.len();
                    pieces.push(Piece::Lit((*l).into()));
                }
                Part::Group(g) => {
                    assert!(
                        !matches!(pieces.last(), Some(Piece::Param(_))),
                        "two parameters in a row in {path}: separate them with literal text"
                    );
                    let (name, re) = match parse_group(g) {
                        Seg::Param(n) => (n, None),
                        Seg::Regex(n, src) => {
                            shape.push_str("{:");
                            shape.push_str(src);
                            shape.push('}');
                            (n, Some(Matcher::new(src, path)))
                        }
                        _ => panic!("a wildcard must be a whole segment: {path}"),
                    };
                    if re.is_none() {
                        shape.push_str("{}");
                    }
                    assert!(!name.is_empty(), "unnamed parameter in {path}");
                    names.push(name.into());
                    pieces.push(Piece::Param(re));
                }
            }
        }
        PartialChild {
            shape: shape.into(),
            names,
            pieces,
            lit_len,
            node: Node::default(),
        }
    }
}

impl Leaf {
    fn new(names: Vec<Box<str>>) -> Leaf {
        Leaf {
            routes: Vec::new(),
            names: intern(names),
            allow: Box::default(),
        }
    }

    fn add(&mut self, method: Method, svc: Arc<dyn Service>, path: &str) {
        assert!(
            !self.routes.iter().any(|r| r.method == method),
            "duplicate route {} {path}",
            method.as_str()
        );
        let info = route_info(&method, path);
        self.routes.push(Route { method, svc, info });
        self.allow = allow(self).into();
    }
}

/// Wraps `svc` in `mw`.
struct Layered {
    mw: Arc<dyn Middleware>,
    next: Arc<dyn Service>,
}

impl Service for Layered {
    fn call(&self, ctx: &mut Context) {
        self.mw.handle(ctx, &*self.next);
    }

    fn body_mode(&self, req: &Request) -> BodyMode {
        self.next.body_mode(req)
    }

    fn streams_bodies(&self) -> bool {
        self.next.streams_bodies()
    }
}

/// The local key under which the router tells the fallback which methods a path allows.
const ALLOW: &str = "akio.allow";

/// Default fallback: 405 with `Allow` when the path exists for other methods, else 404.
struct DefaultFallback;

impl Service for DefaultFallback {
    fn call(&self, ctx: &mut Context) {
        match ctx.local(ALLOW).map(str::to_owned) {
            Some(allow) => {
                ctx.respond(Response::text(405, "Method Not Allowed").header("Allow", allow));
            }
            None => ctx.text(404, "Not Found"),
        }
    }

    fn streams_bodies(&self) -> bool {
        false
    }
}

/// Routes requests to [`Service`]s by method and path. A `Router` is itself a [`Service`].
///
/// Patterns are made of `/`-separated segments: `users` (static), `{name}.txt` or `v{n:[0-9]+}`
/// (partial segment: literal text and parameters), `{id:[0-9]+}` (regexp parameter), `:id` or
/// `{id}` (parameter), `*rest` or `{*rest}` (wildcard, last only). At each level static beats
/// partial beats regexp beats plain parameter beats wildcard, with backtracking. Routing does
/// not allocate; see [`Context::param`] for how values are decoded.
pub struct Router {
    root: Node,
    /// Every registration, kept so a router can be nested into another.
    registered: Vec<(Method, String, Arc<dyn Service>)>,
    fallback: Arc<dyn Service>,
    /// Some route (or the fallback) may take its body as a stream: only then is `body_mode`
    /// worth a route lookup.
    streams: bool,
}

impl std::fmt::Debug for Router {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Router").finish_non_exhaustive()
    }
}

impl Default for Router {
    fn default() -> Self {
        Router::new()
    }
}

impl Router {
    /// An empty router.
    pub fn new() -> Router {
        Router {
            root: Node::default(),
            registered: Vec::new(),
            fallback: Arc::new(DefaultFallback),
            streams: false,
        }
    }

    /// Registers `svc` for `method` and `path`. Segments: `users` (static), `{name}.txt`,
    /// `v{major}.{minor}` (partial: literal text and `{…}` parameters, a parameter ending at the
    /// first occurrence of the text after it, a trailing literal matched at the end),
    /// `{id:[0-9]+}` (regexp, whole segment, no `/` inside), `:id` / `{id}` (one segment),
    /// `*rest` / `{*rest}` (everything after, last segment only).
    ///
    /// # Panics
    /// On a duplicate route, a parameter name that conflicts with a sibling, a wildcard that is
    /// not last or shares its segment, two parameters with no literal text between them,
    /// unbalanced braces, or an invalid or unsupported regexp (syntax: the routing chapter of
    /// the guide).
    #[must_use]
    pub fn route(mut self, method: Method, path: &str, svc: impl Service) -> Router {
        self.insert(method, path.to_owned(), Arc::new(svc));
        self
    }

    fn insert(&mut self, method: Method, path: String, svc: Arc<dyn Service>) {
        self.streams |= svc.streams_bodies();
        let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        let mut names: Vec<Box<str>> = Vec::new();
        let mut node = &mut self.root;
        for (i, seg) in segs.iter().enumerate() {
            match parse_seg(seg) {
                Seg::Wild(name) => {
                    assert!(
                        i == segs.len() - 1,
                        "wildcard must be the last segment: {path}"
                    );
                    names.push(name.into());
                    let (n, leaf) = node
                        .wild
                        .get_or_insert_with(|| (name.into(), Leaf::new(names)));
                    assert!(&**n == name, "wildcard name conflict in {path}");
                    leaf.add(method.clone(), svc.clone(), &path);
                    self.registered.push((method, path, svc));
                    return;
                }
                Seg::Param(name) => {
                    let (n, child) = node
                        .param
                        .get_or_insert_with(|| (name.into(), Box::default()));
                    assert!(
                        &**n == name,
                        "parameter name conflict in {path}: :{n} vs :{name}"
                    );
                    names.push(name.into());
                    node = child;
                }
                Seg::Regex(name, src) => {
                    let at = match node.regexes.iter().position(|c| &*c.src == src) {
                        Some(at) => {
                            assert!(
                                &*node.regexes[at].name == name,
                                "parameter name conflict in {path}: {{{}:{src}}} vs {{{name}:{src}}}",
                                node.regexes[at].name
                            );
                            at
                        }
                        None => {
                            node.regexes.push(RegexChild {
                                name: name.into(),
                                src: src.into(),
                                re: Matcher::new(src, &path),
                                node: Node::default(),
                            });
                            node.regexes.len() - 1
                        }
                    };
                    names.push(name.into());
                    node = &mut node.regexes[at].node;
                }
                Seg::Partial(parts) => {
                    let child = PartialChild::new(&parts, &path);
                    let at = match node.partials.iter().position(|c| c.shape == child.shape) {
                        Some(at) => {
                            assert!(
                                node.partials[at].names == child.names,
                                "parameter name conflict in {path}: {seg} vs {{{}}}",
                                node.partials[at].names.join("},{")
                            );
                            at
                        }
                        None => {
                            // Most literal text first; equal amounts keep registration order.
                            let at = node
                                .partials
                                .iter()
                                .position(|c| c.lit_len < child.lit_len)
                                .unwrap_or(node.partials.len());
                            node.partials.insert(at, child);
                            at
                        }
                    };
                    names.extend(node.partials[at].names.iter().cloned());
                    node = &mut node.partials[at].node;
                }
                Seg::Static(seg) => {
                    let at = match node.statics.iter().position(|(s, _)| &**s == seg) {
                        Some(at) => at,
                        None => {
                            node.statics.push((seg.into(), Node::default()));
                            node.statics.len() - 1
                        }
                    };
                    node = &mut node.statics[at].1;
                }
            }
        }
        node.leaf
            .get_or_insert_with(|| Leaf::new(names))
            .add(method.clone(), svc.clone(), &path);
        self.registered.push((method, path, svc));
    }

    /// `GET path`.
    #[must_use]
    pub fn get(self, path: &str, svc: impl Service) -> Router {
        self.route(Method::Get, path, svc)
    }
    /// `POST path`.
    #[must_use]
    pub fn post(self, path: &str, svc: impl Service) -> Router {
        self.route(Method::Post, path, svc)
    }
    /// `PUT path`.
    #[must_use]
    pub fn put(self, path: &str, svc: impl Service) -> Router {
        self.route(Method::Put, path, svc)
    }
    /// `DELETE path`.
    #[must_use]
    pub fn delete(self, path: &str, svc: impl Service) -> Router {
        self.route(Method::Delete, path, svc)
    }
    /// `PATCH path`.
    #[must_use]
    pub fn patch(self, path: &str, svc: impl Service) -> Router {
        self.route(Method::Patch, path, svc)
    }
    /// `OPTIONS path`.
    #[must_use]
    pub fn options(self, path: &str, svc: impl Service) -> Router {
        self.route(Method::Options, path, svc)
    }

    /// Replaces the answer for unknown paths and wrong methods. The 405 `Allow` list is in
    /// `ctx.local("akio.allow")` when the path exists.
    #[must_use]
    pub fn fallback(mut self, svc: impl Service) -> Router {
        self.fallback = Arc::new(svc);
        self.streams = self.streams_of_registered();
        self
    }

    fn streams_of_registered(&self) -> bool {
        self.fallback.streams_bodies() || self.registered.iter().any(|(_, _, s)| s.streams_bodies())
    }

    /// Wraps every route registered so far, and the fallback, in `mw` (the last layer added is
    /// the outermost). Routes added later are not wrapped.
    #[must_use]
    pub fn layer(mut self, mw: impl Middleware) -> Router {
        let mw: Arc<dyn Middleware> = Arc::new(mw);
        let wrap = |svc: Arc<dyn Service>| -> Arc<dyn Service> {
            Arc::new(Layered {
                mw: mw.clone(),
                next: svc,
            })
        };
        let old = std::mem::take(&mut self.registered);
        self.root = Node::default();
        self.streams = false;
        for (m, p, svc) in old {
            self.insert(m, p, wrap(svc));
        }
        self.fallback = wrap(self.fallback.clone());
        self.streams = self.streams_of_registered();
        self
    }

    /// Mounts `other` under `prefix` (`/api` + `/users/:id` = `/api/users/:id`). `other`'s layers
    /// stay in effect for its routes.
    #[must_use]
    pub fn nest(mut self, prefix: &str, other: Router) -> Router {
        let prefix = prefix.trim_end_matches('/');
        for (m, p, svc) in other.registered {
            self.insert(m, format!("{prefix}{p}"), svc);
        }
        self
    }

    /// The leaf matching `path[pos..]` below `node`; parameter ranges are pushed onto `out`
    /// (and popped again on backtracking).
    fn find<'a>(node: &'a Node, path: &str, pos: usize, out: &mut Ranges) -> Option<&'a Leaf> {
        let Some((s, e)) = next_seg(path, pos) else {
            if let Some(l) = &node.leaf {
                return Some(l);
            }
            // `/files` also matches `/files/*rest` with an empty rest.
            return node.wild.as_ref().map(|(_, l)| {
                out.push(path.len(), path.len());
                l
            });
        };
        let seg = &path[s..e];
        if let Some((_, child)) = node.statics.iter().find(|(k, _)| **k == *seg) {
            if let Some(l) = Self::find(child, path, e, out) {
                return Some(l);
            }
        }
        let mark = out.len();
        for c in &node.partials {
            if c.matches(seg, s, out) {
                if let Some(l) = Self::find(&c.node, path, e, out) {
                    return Some(l);
                }
                out.truncate(mark);
            }
        }
        for c in &node.regexes {
            if c.re.is_match(seg) {
                out.push(s, e);
                if let Some(l) = Self::find(&c.node, path, e, out) {
                    return Some(l);
                }
                out.truncate(mark);
            }
        }
        if let Some((_, child)) = &node.param {
            out.push(s, e);
            if let Some(l) = Self::find(child, path, e, out) {
                return Some(l);
            }
            out.truncate(mark);
        }
        node.wild.as_ref().map(|(_, l)| {
            out.push(s, path.trim_end_matches('/').len());
            l
        })
    }

    /// `ws`: an extended CONNECT for `websocket` (RFC 9220), which a GET route answers as it
    /// answers an HTTP/1.1 upgrade unless the path has a CONNECT route.
    fn resolve<'a>(
        &'a self,
        path: &str,
        method: &Method,
        ws: bool,
        out: &mut Ranges,
    ) -> Resolved<'a> {
        let Some(leaf) = Router::find(&self.root, path, 0, out) else {
            return Resolved::NotFound;
        };
        let routes = &leaf.routes;
        let route = routes.iter().find(|r| &r.method == method).or_else(|| {
            // HEAD is answered by the GET route (the body is dropped when encoding), and so is
            // WebSocket over HTTP/3.
            (*method == Method::Head || ws)
                .then(|| routes.iter().find(|r| r.method == Method::Get))
                .flatten()
        });
        match route {
            Some(r) => Resolved::Route(r, leaf.names),
            None => Resolved::NotAllowed(leaf),
        }
    }

    /// Looks up the route `method path` would be dispatched to, without running anything and
    /// without allocating. `None` when no route matches (a 404 or 405). Parameter values are raw.
    pub fn lookup<'r, 'p>(&'r self, method: &Method, path: &'p str) -> Option<RouteMatch<'r, 'p>> {
        let mut ranges = Ranges::default();
        match self.resolve(path, method, false, &mut ranges) {
            Resolved::Route(_, names) => Some(RouteMatch {
                names,
                ranges,
                path,
            }),
            _ => None,
        }
    }
}

/// A route found by [`Router::lookup`].
#[derive(Debug)]
pub struct RouteMatch<'r, 'p> {
    names: &'r [Box<str>],
    ranges: Ranges,
    path: &'p str,
}

impl<'r, 'p> RouteMatch<'r, 'p> {
    /// The raw (not percent-decoded) value of parameter `name`.
    pub fn param(&self, name: &str) -> Option<&'p str> {
        let i = self.names.iter().position(|n| &**n == name)?;
        self.path.get(self.ranges.get(i))
    }

    /// Every parameter, in path order, as `(name, raw value)`.
    pub fn params(&self) -> impl Iterator<Item = (&'r str, &'p str)> + '_ {
        let path = self.path;
        self.names
            .iter()
            .enumerate()
            .map(move |(i, n)| (&**n, &path[self.ranges.get(i)]))
    }
}

/// Where a request goes.
enum Resolved<'a> {
    Route(&'a Route, &'static [Box<str>]),
    /// The path exists, the method does not.
    NotAllowed(&'a Leaf),
    NotFound,
}

/// The `Allow` header for a path with these routes.
fn allow(leaf: &Leaf) -> String {
    let mut allow: Vec<&str> = leaf.routes.iter().map(|r| r.method.as_str()).collect();
    if leaf.routes.iter().any(|r| r.method == Method::Get) {
        allow.push("HEAD");
    }
    allow.sort_unstable();
    allow.join(", ")
}

/// An extended CONNECT for `websocket` (RFC 9220).
fn is_ws_connect(req: &Request) -> bool {
    req.method == Method::Connect && req.protocol.as_deref() == Some("websocket")
}

impl Service for Router {
    fn call(&self, ctx: &mut Context) {
        let mut ranges = Ranges::default();
        let ws = is_ws_connect(ctx.req());
        match self.resolve(ctx.path(), ctx.method(), ws, &mut ranges) {
            Resolved::Route(r, names) => {
                if !names.is_empty() {
                    ctx.set_params(Params::new(names, ranges, ctx.path()));
                }
                ctx.set_route(r.info);
                r.svc.call(ctx);
            }
            Resolved::NotAllowed(leaf) => {
                ctx.set_local(ALLOW, &*leaf.allow);
                self.fallback.call(ctx);
            }
            Resolved::NotFound => self.fallback.call(ctx),
        }
    }

    fn body_mode(&self, req: &Request) -> BodyMode {
        if !self.streams {
            return BodyMode::Buffered;
        }
        let mut ranges = Ranges::default();
        match self.resolve(req.path(), &req.method, is_ws_connect(req), &mut ranges) {
            Resolved::Route(r, _) => r.svc.body_mode(req),
            _ => self.fallback.body_mode(req),
        }
    }

    fn streams_bodies(&self) -> bool {
        self.streams
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn router() -> Router {
        let nop = |_: &mut Context| {};
        Router::new()
            .get("/", nop)
            .get("/users/me", nop)
            .get("/users/:id", nop)
            .post("/users/:id", nop)
            .get("/users/:id/posts/:post", nop)
            .get("/files/*path", nop)
            .get("/a/b/c", nop)
    }

    fn matched(r: &Router, path: &str) -> Option<(usize, Vec<(String, String)>)> {
        let mut ranges = Ranges::default();
        Router::find(&r.root, path, 0, &mut ranges).map(|leaf| {
            let params = leaf
                .names
                .iter()
                .enumerate()
                .map(|(i, n)| (n.to_string(), path[ranges.get(i)].to_owned()))
                .collect();
            (leaf.routes.len(), params)
        })
    }

    fn p(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
            .collect()
    }

    #[test]
    fn static_beats_param_beats_wildcard() {
        let r = router();
        // `/users/me` is the static route (1 method), not `:id` (2 methods).
        assert_eq!(matched(&r, "/users/me"), Some((1, vec![])));
        assert_eq!(matched(&r, "/users/42"), Some((2, p(&[("id", "42")]))));
        assert_eq!(
            matched(&r, "/users/42/posts/7"),
            Some((1, p(&[("id", "42"), ("post", "7")])))
        );
        assert_eq!(
            matched(&r, "/files/a/b/c.txt"),
            Some((1, p(&[("path", "a/b/c.txt")])))
        );
        assert_eq!(
            matched(&r, "/files/a/b/"),
            Some((1, p(&[("path", "a/b")]))),
            "a trailing slash is not part of the wildcard"
        );
        assert_eq!(
            matched(&r, "/files"),
            Some((1, p(&[("path", "")]))),
            "the wildcard may match nothing"
        );
        assert_eq!(matched(&r, "/"), Some((1, vec![])));
        assert_eq!(matched(&r, "/nope"), None);
        assert_eq!(matched(&r, "/users/42/other"), None);
    }

    #[test]
    fn backtracks_from_a_static_dead_end_into_a_param() {
        let nop = |_: &mut Context| {};
        let r = Router::new()
            .get("/x/special/deep", nop)
            .get("/x/:v/shallow", nop);
        // `/x/special/shallow`: the static branch `special` dead-ends, `:v` must still match.
        assert_eq!(
            matched(&r, "/x/special/shallow"),
            Some((1, p(&[("v", "special")])))
        );
    }

    #[test]
    fn regexp_classes_are_ascii_and_flags_work() {
        let nop = |_: &mut Context| {};
        let r = Router::new()
            .get("/n/{id:\\d+}", nop)
            .get("/n/{name}", nop)
            .get("/w/{w:\\w+}", nop)
            .get("/i/{tag:(?i)ab[c-e]}", nop)
            .get("/b/{x:a\\b.*}", nop)
            .get("/v{major:\\d+}.{minor:\\d+}", nop);
        assert_eq!(matched(&r, "/n/0042"), Some((1, p(&[("id", "0042")]))));
        // Arabic-Indic and full-width digits are not `\d` in a route.
        assert_eq!(matched(&r, "/n/٤٢"), Some((1, p(&[("name", "٤٢")]))));
        assert_eq!(matched(&r, "/n/４２"), Some((1, p(&[("name", "４２")]))));
        assert_eq!(matched(&r, "/w/a_9"), Some((1, p(&[("w", "a_9")]))));
        assert_eq!(matched(&r, "/w/é"), None);
        assert_eq!(matched(&r, "/i/aBD"), Some((1, p(&[("tag", "aBD")]))));
        assert_eq!(matched(&r, "/i/abf"), None);
        // ASCII word boundary: `é` is not a word character.
        assert_eq!(matched(&r, "/b/a-x"), Some((1, p(&[("x", "a-x")]))));
        assert_eq!(matched(&r, "/b/aé"), Some((1, p(&[("x", "aé")]))));
        assert_eq!(matched(&r, "/b/ab"), None);
        assert_eq!(
            matched(&r, "/v1.20"),
            Some((1, p(&[("major", "1"), ("minor", "20")])))
        );
        assert_eq!(matched(&r, "/v1.٢"), None);
    }

    #[test]
    #[should_panic(expected = "duplicate group name")]
    fn duplicate_group_names_panic() {
        let _ = Router::new().get("/a/{x:(?P<n>a)|(?P<n>b)}", |_: &mut Context| {});
    }

    #[test]
    fn regexp_params_sit_between_static_and_plain() {
        let nop = |_: &mut Context| {};
        let r = Router::new()
            .get("/u/me", nop)
            .get("/u/{id:[0-9]+}", nop)
            .post("/u/{id:[0-9]+}", nop)
            .put("/u/{id:[0-9]+}", nop)
            .get("/u/{hex:0x[0-9a-f]+}/x", nop)
            .get("/u/{name}", nop)
            .get("/u/{name}/x", nop)
            .get("/u/*rest", nop)
            .get("/d/{date:\\d{4}-\\d{2}}", nop);
        assert_eq!(matched(&r, "/u/me"), Some((1, vec![])));
        assert_eq!(matched(&r, "/u/42"), Some((3, p(&[("id", "42")]))));
        assert_eq!(
            matched(&r, "/u/42x"),
            Some((1, p(&[("name", "42x")]))),
            "the regexp must match the whole segment"
        );
        assert_eq!(matched(&r, "/u/0x1f/x"), Some((1, p(&[("hex", "0x1f")]))));
        // The regexp branch dead-ends (no `/u/{id}/x`): backtrack into `{name}`.
        assert_eq!(matched(&r, "/u/42/x"), Some((1, p(&[("name", "42")]))));
        assert_eq!(matched(&r, "/u/a/b/c"), Some((1, p(&[("rest", "a/b/c")]))));
        assert_eq!(
            matched(&r, "/d/2026-11"),
            Some((1, p(&[("date", "2026-11")])))
        );
        assert_eq!(matched(&r, "/d/2026-1"), None);
    }

    #[test]
    fn partial_segments_match_literal_text_around_params() {
        let nop = |_: &mut Context| {};
        let r = Router::new()
            .get("/f/{name}.txt", nop)
            .get("/f/{name}.tar.gz", nop)
            .get("/f/{name}.{ext}", nop)
            .get("/api/v{version}/x", nop)
            .get("/api/v{major:[0-9]+}.{minor:[0-9]+}/y", nop)
            .get("/r/{from}-{to:[0-9]+}", nop)
            .get("/p/pre-{mid}-post", nop);
        assert_eq!(matched(&r, "/f/a.txt"), Some((1, p(&[("name", "a")]))));
        // A trailing literal is matched at the end of the segment.
        assert_eq!(matched(&r, "/f/a.b.txt"), Some((1, p(&[("name", "a.b")]))));
        // More literal text wins: `.tar.gz` before `.{ext}`.
        assert_eq!(matched(&r, "/f/x.tar.gz"), Some((1, p(&[("name", "x")]))));
        // A parameter ends at the first occurrence of the literal after it.
        assert_eq!(
            matched(&r, "/f/a.b.c"),
            Some((1, p(&[("name", "a"), ("ext", "b.c")])))
        );
        assert_eq!(matched(&r, "/f/.txt"), None, "parameters are not empty");
        assert_eq!(matched(&r, "/f/txt"), None);
        assert_eq!(matched(&r, "/api/v2/x"), Some((1, p(&[("version", "2")]))));
        assert_eq!(matched(&r, "/api/v/x"), None);
        assert_eq!(
            matched(&r, "/api/v1.10/y"),
            Some((1, p(&[("major", "1"), ("minor", "10")])))
        );
        assert_eq!(matched(&r, "/api/v1.x/y"), None, "regexp pieces must match");
        assert_eq!(
            matched(&r, "/r/a-b-12"),
            None,
            "`from` ends at the first `-`, and `to` = `b-12` fails its regexp"
        );
        assert_eq!(
            matched(&r, "/r/ab-12"),
            Some((1, p(&[("from", "ab"), ("to", "12")])))
        );
        assert_eq!(
            matched(&r, "/p/pre-a-b-post"),
            Some((1, p(&[("mid", "a-b")])))
        );
        assert_eq!(matched(&r, "/p/pre--post"), None);
        assert_eq!(
            matched(&r, "/p/pre-post"),
            None,
            "prefix and suffix overlap"
        );
        // Non-ASCII text before a literal.
        assert_eq!(matched(&r, "/f/é.txt"), Some((1, p(&[("name", "é")]))));
        assert_eq!(
            matched(&r, "/f/éé.x"),
            Some((1, p(&[("name", "éé"), ("ext", "x")])))
        );
    }

    #[test]
    fn partial_segments_sit_between_static_and_regexp() {
        let nop = |_: &mut Context| {};
        let r = Router::new()
            .get("/u/me.json", nop)
            .get("/u/{id}.json", nop)
            .post("/u/{id}.json", nop)
            .get("/u/{any:.+}", nop)
            .put("/u/{any:.+}", nop)
            .get("/u/{name}", nop)
            .get("/v{n}/deep/end", nop)
            .get("/{seg:v[0-9]+}/deep/other", nop)
            .get("/*rest", nop);
        assert_eq!(matched(&r, "/u/me.json"), Some((1, vec![])), "static first");
        assert_eq!(
            matched(&r, "/u/7.json"),
            Some((2, p(&[("id", "7")]))),
            "partial before regexp"
        );
        assert_eq!(matched(&r, "/u/7.xml"), Some((2, p(&[("any", "7.xml")]))));
        // The partial branch dead-ends below: backtrack into the regexp, then the wildcard.
        assert_eq!(
            matched(&r, "/v1/deep/other"),
            Some((1, p(&[("seg", "v1")])))
        );
        assert_eq!(matched(&r, "/v1/deep/end"), Some((1, p(&[("n", "1")]))));
        assert_eq!(
            matched(&r, "/v1/deep/none"),
            Some((1, p(&[("rest", "v1/deep/none")])))
        );
    }

    #[test]
    fn partial_segment_lookup_reports_params_in_path_order() {
        let nop = |_: &mut Context| {};
        let r = Router::new().get("/{owner}/{repo}.git/info/{ref}..{other}", nop);
        let m = r.lookup(&Method::Get, "/me/akio.git/info/a..b").unwrap();
        assert_eq!(
            m.params().collect::<Vec<_>>(),
            vec![
                ("owner", "me"),
                ("repo", "akio"),
                ("ref", "a"),
                ("other", "b")
            ]
        );
    }

    #[test]
    fn literal_braces_and_regexp_counts_still_parse() {
        // A regexp with a brace in a class keeps working as a whole segment.
        let nop = |_: &mut Context| {};
        let r = Router::new()
            .get("/a/{x:[{]+}", nop)
            .get("/b/{d:\\d{2}}.{e:[a-z]{2,3}}", nop);
        assert_eq!(matched(&r, "/a/{{"), Some((1, p(&[("x", "{{")]))));
        assert_eq!(
            matched(&r, "/b/12.txt"),
            Some((1, p(&[("d", "12"), ("e", "txt")])))
        );
        assert_eq!(matched(&r, "/b/123.txt"), None);
    }

    #[test]
    #[should_panic(expected = "two parameters in a row")]
    fn adjacent_partial_params_panic() {
        let nop = |_: &mut Context| {};
        let _ = Router::new().get("/a/x{a}{b}", nop);
    }

    #[test]
    #[should_panic(expected = "wildcard must be a whole segment")]
    fn wildcard_in_a_partial_segment_panics() {
        let nop = |_: &mut Context| {};
        let _ = Router::new().get("/a/x-{*rest}", nop);
    }

    #[test]
    #[should_panic(expected = "unbalanced braces")]
    fn unbalanced_braces_panic() {
        let nop = |_: &mut Context| {};
        let _ = Router::new().get("/a/x{y", nop);
    }

    #[test]
    #[should_panic(expected = "parameter name conflict")]
    fn conflicting_partial_param_names_panic() {
        let nop = |_: &mut Context| {};
        let _ = Router::new()
            .get("/a/{x}.txt", nop)
            .get("/a/{y}.txt/b", nop);
    }

    #[test]
    #[should_panic(expected = "duplicate route")]
    fn duplicate_partial_routes_panic() {
        let nop = |_: &mut Context| {};
        let _ = Router::new().get("/a/{x}.txt", nop).get("/a/{x}.txt", nop);
    }

    #[test]
    fn brace_syntax_for_plain_params_and_wildcards() {
        let nop = |_: &mut Context| {};
        let r = Router::new()
            .get("/a/{x}/b", nop)
            .get("/a/:x/c", nop)
            .get("/w/{*all}", nop);
        assert_eq!(matched(&r, "/a/1/b"), Some((1, p(&[("x", "1")]))));
        assert_eq!(matched(&r, "/a/1/c"), Some((1, p(&[("x", "1")]))));
        assert_eq!(matched(&r, "/w/q/r"), Some((1, p(&[("all", "q/r")]))));
    }

    #[test]
    fn many_params_spill_past_the_inline_buffer() {
        let nop = |_: &mut Context| {};
        let r = Router::new().get("/:a/:b/:c/:d/:e/:f/:g/:h/*i", nop);
        let (_, got) = matched(&r, "/1/2/3/4/5/6/7/8/9/10").unwrap();
        assert_eq!(
            got,
            p(&[
                ("a", "1"),
                ("b", "2"),
                ("c", "3"),
                ("d", "4"),
                ("e", "5"),
                ("f", "6"),
                ("g", "7"),
                ("h", "8"),
                ("i", "9/10")
            ])
        );
        // Backtracking across the spill boundary truncates correctly.
        let r = Router::new()
            .get("/:a/:b/:c/:d/:e/:f/:g/x", nop)
            .get("/:a/:b/:c/:d/:e/:f/*rest", nop);
        let (_, got) = matched(&r, "/1/2/3/4/5/6/7/y").unwrap();
        assert_eq!(got.len(), 7);
        assert_eq!(got[6], ("rest".into(), "7/y".into()));
    }

    #[test]
    fn params_decode_once_and_keep_the_raw_text() {
        let nop = |_: &mut Context| {};
        let r = Router::new().get("/f/:name/*rest", nop);
        let path = "/f/a%20b/c%2Fd/%zz";
        let mut ranges = Ranges::default();
        let leaf = Router::find(&r.root, path, 0, &mut ranges).unwrap();
        let params = Params::new(leaf.names, ranges, path);
        assert_eq!(params.get("name", path), Some("a b"));
        assert_eq!(params.raw("name", path), Some("a%20b"));
        // A malformed escape leaves the raw text.
        assert_eq!(params.get("rest", path), Some("c%2Fd/%zz"));
        assert_eq!(params.get("nope", path), None);
        let path = "/f/x/y%2Fz";
        let mut ranges = Ranges::default();
        let leaf = Router::find(&r.root, path, 0, &mut ranges).unwrap();
        let params = Params::new(leaf.names, ranges, path);
        assert_eq!(params.get("rest", path), Some("y/z"));
        assert_eq!(params.raw("rest", path), Some("y%2Fz"));
    }

    #[test]
    fn lookup_reports_matches_without_dispatching() {
        let r = router();
        let m = r.lookup(&Method::Get, "/users/42/posts/7").unwrap();
        assert_eq!(m.param("post"), Some("7"));
        assert_eq!(
            m.params().collect::<Vec<_>>(),
            vec![("id", "42"), ("post", "7")]
        );
        assert!(
            r.lookup(&Method::Head, "/users/me").is_some(),
            "HEAD via GET"
        );
        assert!(r.lookup(&Method::Delete, "/users/1").is_none(), "405");
        assert!(r.lookup(&Method::Get, "/zzz").is_none(), "404");
    }

    #[test]
    fn trailing_and_duplicate_slashes_are_ignored() {
        let r = router();
        assert!(matched(&r, "/users/42/").is_some());
        assert!(matched(&r, "//users//42").is_some());
    }

    #[test]
    fn body_mode_is_asked_only_when_a_route_streams() {
        use crate::context::Streaming;
        let plain = Router::new().post("/a", |c: &mut Context| c.text(200, "a"));
        assert!(!plain.streams_bodies());
        let plain = plain.layer(|c: &mut Context, n: &dyn Service| n.call(c));
        assert!(!plain.streams_bodies());
        let streaming = plain.post("/s", Streaming(|c: &mut Context| c.text(200, "s")));
        assert!(streaming.streams_bodies());
        let req = Request::new(Method::Post, "/s");
        assert_eq!(streaming.body_mode(&req), BodyMode::Stream);
        let req = Request::new(Method::Post, "/a");
        assert_eq!(streaming.body_mode(&req), BodyMode::Buffered);
        // Interned names: the same list is shared, and routes without parameters have none.
        let r = Router::new()
            .get("/u/:id", |c: &mut Context| c.text(200, ""))
            .get("/v/:id", |c: &mut Context| c.text(200, ""));
        let mut ranges = Ranges::default();
        let a = Router::find(&r.root, "/u/1", 0, &mut ranges).unwrap().names;
        let mut ranges = Ranges::default();
        let b = Router::find(&r.root, "/v/1", 0, &mut ranges).unwrap().names;
        assert!(std::ptr::eq(a, b));
    }

    #[test]
    #[should_panic(expected = "duplicate route")]
    fn duplicate_routes_panic() {
        let nop = |_: &mut Context| {};
        let _ = Router::new().get("/a", nop).get("/a", nop);
    }

    #[test]
    #[should_panic(expected = "duplicate route")]
    fn duplicate_wildcard_routes_panic() {
        let nop = |_: &mut Context| {};
        let _ = Router::new().get("/a/*x", nop).get("/a/*x", nop);
    }

    #[test]
    #[should_panic(expected = "parameter name conflict")]
    fn conflicting_param_names_panic() {
        let nop = |_: &mut Context| {};
        let _ = Router::new().get("/a/:x", nop).get("/a/:y/b", nop);
    }

    #[test]
    #[should_panic(expected = "parameter name conflict")]
    fn conflicting_regexp_param_names_panic() {
        let nop = |_: &mut Context| {};
        let _ = Router::new()
            .get("/a/{x:[0-9]+}", nop)
            .get("/a/{y:[0-9]+}/b", nop);
    }

    #[test]
    #[should_panic(expected = "bad parameter regexp")]
    fn invalid_regexp_panics() {
        let nop = |_: &mut Context| {};
        let _ = Router::new().get("/a/{x:[0-9}", nop);
    }

    #[test]
    fn nesting_prefixes_routes() {
        let nop = |_: &mut Context| {};
        let api = Router::new().get("/users/:id", nop);
        let r = Router::new().nest("/api/v1/", api);
        assert!(matched(&r, "/api/v1/users/9").is_some());
        assert!(matched(&r, "/users/9").is_none());
    }

    #[test]
    fn compact_params_spill_decode_pin_and_long_paths() {
        let nop = |_: &mut Context| {};
        // 8 parameters (> INLINE=6) plus backtracking and percent-encoding.
        let r = Router::new()
            .get("/:a/:b/:c/:d/:e/:f/:g/:h/miss", nop)
            .get("/:a/:b/:c/:d/:e/:f/:g/:h", nop);
        let path = "/1/2/3/4/5/6/7/a%20b";
        let mut ranges = Ranges::default();
        let leaf = Router::find(&r.root, path, 0, &mut ranges).unwrap();
        let mut params = Params::new(leaf.names, ranges, path);
        assert_eq!(params.get("a", path), Some("1"));
        assert_eq!(params.get("f", path), Some("6"));
        assert_eq!(params.get("g", path), Some("7"));
        assert_eq!(params.raw("h", path), Some("a%20b"));
        assert_eq!(params.get("h", path), Some("a b"));
        params.pin(path);
        assert_eq!(params.get("g", "/mutated"), Some("7"));
        assert_eq!(params.get("h", "/mutated"), Some("a b"));

        // Path exceeding u16::MAX bytes spills the large-offset range cleanly.
        let r_long = Router::new().get("/p/:big/:tail", nop);
        let big = "x".repeat(70_000);
        let long_path = format!("/p/{big}/end%21");
        let mut ranges = Ranges::default();
        let leaf = Router::find(&r_long.root, &long_path, 0, &mut ranges).unwrap();
        let params = Params::new(leaf.names, ranges, &long_path);
        assert_eq!(params.get("big", &long_path), Some(big.as_str()));
        assert_eq!(params.raw("tail", &long_path), Some("end%21"));
        assert_eq!(params.get("tail", &long_path), Some("end!"));

        // Common route with <= 6 unescaped params keeps `extra == None` (zero extra heap).
        let r_plain = Router::new().get("/delay/:ms", nop);
        let mut ranges = Ranges::default();
        let leaf = Router::find(&r_plain.root, "/delay/10", 0, &mut ranges).unwrap();
        let params = Params::new(leaf.names, ranges, "/delay/10");
        assert!(params.extra.is_none());
        assert_eq!(params.get("ms", "/delay/10"), Some("10"));
    }
}
