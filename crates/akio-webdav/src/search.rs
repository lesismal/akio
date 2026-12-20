//! SEARCH (RFC 5323) with the `DAV:basicsearch` grammar: which properties to return, the
//! scopes to look in, a condition, an order and a limit.

use std::cmp::Ordering;
use std::collections::HashMap;

use crate::xml::{DAV, Element, Name};

/// Where to look: an href (relative to the request URI or absolute) and a depth.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Scope {
    pub(crate) href: String,
    /// `None` for infinity.
    pub(crate) depth: Option<usize>,
}

/// What to return for each match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Select {
    AllProp,
    Prop(Vec<Name>),
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Expr {
    And(Vec<Expr>),
    Or(Vec<Expr>),
    Not(Box<Expr>),
    Cmp {
        op: Op,
        prop: Name,
        literal: String,
        caseless: bool,
    },
    Like {
        prop: Name,
        pattern: String,
        caseless: bool,
    },
    IsCollection,
    IsDefined(Name),
    Contains(String),
    False,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Op {
    Eq,
    Lt,
    Gt,
    Lte,
    Gte,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Order {
    pub(crate) prop: Name,
    pub(crate) descending: bool,
    pub(crate) caseless: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Query {
    pub(crate) select: Select,
    pub(crate) scopes: Vec<Scope>,
    pub(crate) cond: Option<Expr>,
    pub(crate) order: Vec<Order>,
    pub(crate) limit: Option<usize>,
}

fn caseless(el: &Element) -> bool {
    el.attrs
        .iter()
        .any(|(n, v)| n.local == "caseless" && v == "yes")
}

fn prop_name(el: &Element) -> Option<Name> {
    let p = el.child(DAV, "prop")?;
    let mut it = p.elements();
    let n = it.next()?.name.clone();
    it.next().is_none().then_some(n)
}

fn literal(el: &Element) -> Option<String> {
    el.child(DAV, "literal")
        .or_else(|| el.child(DAV, "typed-literal"))
        .map(Element::text_deep)
}

fn expr(el: &Element) -> Option<Expr> {
    if el.name.ns != DAV {
        return None;
    }
    let kids = || el.elements().map(expr).collect::<Option<Vec<_>>>();
    let cmp = |op| {
        Some(Expr::Cmp {
            op,
            prop: prop_name(el)?,
            literal: literal(el)?,
            caseless: caseless(el),
        })
    };
    match el.name.local.as_str() {
        "and" => Some(Expr::And(kids()?)),
        "or" => Some(Expr::Or(kids()?)),
        "not" => {
            let mut k = kids()?;
            (k.len() == 1).then(|| Expr::Not(Box::new(k.remove(0))))
        }
        "eq" => cmp(Op::Eq),
        "lt" => cmp(Op::Lt),
        "gt" => cmp(Op::Gt),
        "lte" => cmp(Op::Lte),
        "gte" => cmp(Op::Gte),
        "like" => {
            let pattern = literal(el)?;
            if pattern.chars().count() > MAX_LIKE_PATTERN {
                return None;
            }
            Some(Expr::Like {
                prop: prop_name(el)?,
                pattern,
                caseless: caseless(el),
            })
        }
        "is-collection" => Some(Expr::IsCollection),
        "is-defined" => Some(Expr::IsDefined(prop_name(el)?)),
        "contains" => Some(Expr::Contains(el.text_deep())),
        // Languages are not tracked: no property has one.
        "language-defined" | "language-matches" => Some(Expr::False),
        _ => None,
    }
}

/// Reads a `DAV:searchrequest`; `None` when it is not one in `DAV:basicsearch`.
pub(crate) fn parse(root: &Element) -> Option<Query> {
    if !root.is(DAV, "searchrequest") {
        return None;
    }
    let bs = root.child(DAV, "basicsearch")?;
    let sel = bs.child(DAV, "select")?;
    let select = if sel.child(DAV, "allprop").is_some() {
        Select::AllProp
    } else {
        Select::Prop(
            sel.child(DAV, "prop")?
                .elements()
                .map(|e| e.name.clone())
                .collect(),
        )
    };
    let from = bs.child(DAV, "from")?;
    let mut scopes = Vec::new();
    for sc in from.elements().filter(|e| e.is(DAV, "scope")) {
        let href = sc.child(DAV, "href")?.text_deep().trim().to_owned();
        let depth = match sc.child(DAV, "depth").map(|d| d.text_deep()) {
            None => None,
            Some(d) => match d.trim() {
                "0" => Some(0),
                "1" => Some(1),
                x if x.eq_ignore_ascii_case("infinity") => None,
                _ => return None,
            },
        };
        scopes.push(Scope { href, depth });
    }
    if scopes.is_empty() {
        return None;
    }
    let cond = match bs.child(DAV, "where") {
        None => None,
        Some(w) => {
            let mut it = w.elements();
            let e = expr(it.next()?)?;
            if it.next().is_some() {
                return None;
            }
            Some(e)
        }
    };
    let mut order = Vec::new();
    if let Some(ob) = bs.child(DAV, "orderby") {
        for o in ob.elements().filter(|e| e.is(DAV, "order")) {
            order.push(Order {
                prop: prop_name(o)?,
                descending: o.child(DAV, "descending").is_some(),
                caseless: caseless(o),
            });
        }
    }
    let limit = match bs
        .child(DAV, "limit")
        .and_then(|l| l.child(DAV, "nresults"))
    {
        Some(n) => Some(n.text_deep().trim().parse().ok()?),
        None => None,
    };
    Some(Query {
        select,
        scopes,
        cond,
        order,
        limit,
    })
}

/// What a condition reads from one resource.
pub(crate) trait Subject {
    /// A property's value as text (`None`: not defined).
    fn prop(&self, name: &Name) -> Option<String>;
    fn is_collection(&self) -> bool;
    /// Whether the content holds `text`, ignoring case.
    fn contains(&self, text: &str) -> bool;
}

/// Compares two property values: as numbers when both are, as dates when the property is
/// one, otherwise as text.
pub(crate) fn compare(prop: &Name, a: &str, b: &str, caseless: bool) -> Ordering {
    if let (Ok(x), Ok(y)) = (a.trim().parse::<f64>(), b.trim().parse::<f64>()) {
        return x.partial_cmp(&y).unwrap_or(Ordering::Equal);
    }
    if prop.ns == DAV && matches!(prop.local.as_str(), "getlastmodified" | "creationdate") {
        if let (Some(x), Some(y)) = (date_secs(a), date_secs(b)) {
            return x.cmp(&y);
        }
    }
    if caseless {
        a.to_lowercase().cmp(&b.to_lowercase())
    } else {
        a.cmp(b)
    }
}

/// An HTTP date or an RFC 3339 one (`2026-12-01T10:00:00Z`), as seconds since the epoch.
fn date_secs(s: &str) -> Option<u64> {
    if let Some(t) = akio_http::parse_http_date(s.trim()) {
        return Some(t);
    }
    let s = s.trim();
    let b = s.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[10] != b'T' {
        return None;
    }
    let num = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let (y, m, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (hh, mm, ss) = (num(11..13)?, num(14..16)?, num(17..19)?);
    // days_from_civil.
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(days * 86400 + hh * 3600 + mm * 60 + ss).ok()
}

/// SQL-style `like`: `%` any run, `_` any one character, `\` escapes the next.
pub(crate) const MAX_LIKE_PATTERN: usize = 255;

pub(crate) fn like(value: &str, pattern: &str, caseless: bool) -> bool {
    let (v, p): (Vec<char>, Vec<char>) = if caseless {
        (
            value.to_lowercase().chars().collect(),
            pattern.to_lowercase().chars().collect(),
        )
    } else {
        (value.chars().collect(), pattern.chars().collect())
    };
    if p.len() > MAX_LIKE_PATTERN {
        return false;
    }
    // Tokens: Some(c) a literal, None for `_`, and `%` kept apart.
    #[derive(Clone, Copy, PartialEq)]
    enum T {
        Lit(char),
        One,
        Any,
    }
    let mut toks = Vec::new();
    let mut i = 0;
    while i < p.len() {
        match p[i] {
            '\\' if i + 1 < p.len() => {
                toks.push(T::Lit(p[i + 1]));
                i += 1;
            }
            '%' => {
                if toks.last() != Some(&T::Any) {
                    toks.push(T::Any);
                }
            }
            '_' => toks.push(T::One),
            c => toks.push(T::Lit(c)),
        }
        i += 1;
    }
    // A bit-parallel NFA: one bit per token position (at most 256 bits after collapsing `%`),
    // so each value character costs only a few word operations.
    let m = toks.len();
    let words = m.div_ceil(64).max(1);
    let mut any = vec![0u64; words];
    let mut one = vec![0u64; words];
    let mut lits: HashMap<char, Vec<u64>> = HashMap::new();
    for (i, t) in toks.iter().enumerate() {
        match *t {
            T::Any => any[i / 64] |= 1u64 << (i % 64),
            T::One => one[i / 64] |= 1u64 << (i % 64),
            T::Lit(c) => {
                lits.entry(c).or_insert_with(|| vec![0u64; words])[i / 64] |= 1u64 << (i % 64);
            }
        }
    }
    let shift_or = |src: &[u64], dst: &mut [u64]| {
        let mut carry = 0u64;
        for (d, s) in dst.iter_mut().zip(src) {
            let v = *s;
            *d |= (v << 1) | carry;
            carry = v >> 63;
        }
    };
    let mut state = vec![0u64; words];
    state[0] = 1;
    let closure = |state: &mut Vec<u64>| {
        let start: Vec<u64> = state.iter().zip(&any).map(|(s, a)| s & a).collect();
        shift_or(&start, state);
    };
    closure(&mut state);
    let mut next = vec![0u64; words];
    let mut go = vec![0u64; words];
    let zero = vec![0u64; words];
    for c in v {
        let lit = lits.get(&c).unwrap_or(&zero);
        for i in 0..words {
            next[i] = state[i] & any[i];
            go[i] = state[i] & (one[i] | lit[i]);
        }
        shift_or(&go, &mut next);
        closure(&mut next);
        std::mem::swap(&mut state, &mut next);
        if state.iter().all(|&x| x == 0) {
            return false;
        }
    }
    let tail: Vec<u64> = state.iter().zip(&any).map(|(s, a)| s & a).collect();
    shift_or(&tail, &mut state);
    state[m / 64] & (1u64 << (m % 64)) != 0
}

impl Expr {
    pub(crate) fn eval(&self, s: &dyn Subject) -> bool {
        match self {
            Expr::And(v) => v.iter().all(|e| e.eval(s)),
            Expr::Or(v) => v.iter().any(|e| e.eval(s)),
            Expr::Not(e) => !e.eval(s),
            Expr::Cmp {
                op,
                prop,
                literal,
                caseless,
            } => match s.prop(prop) {
                None => false,
                Some(v) => {
                    let o = compare(prop, &v, literal, *caseless);
                    match op {
                        Op::Eq => o == Ordering::Equal,
                        Op::Lt => o == Ordering::Less,
                        Op::Gt => o == Ordering::Greater,
                        Op::Lte => o != Ordering::Greater,
                        Op::Gte => o != Ordering::Less,
                    }
                }
            },
            Expr::Like {
                prop,
                pattern,
                caseless,
            } => s.prop(prop).is_some_and(|v| like(&v, pattern, *caseless)),
            Expr::IsCollection => s.is_collection(),
            Expr::IsDefined(n) => s.prop(n).is_some(),
            Expr::Contains(t) => s.contains(t),
            Expr::False => false,
        }
    }
}

/// The properties a query's schema describes: name, XML Schema type, caseless.
pub(crate) const SCHEMA: &[(&str, &str, bool)] = &[
    ("displayname", "string", true),
    ("getcontentlength", "nonNegativeInteger", false),
    ("getcontenttype", "string", true),
    ("getetag", "string", false),
    ("getlastmodified", "dateTime", false),
    ("creationdate", "dateTime", false),
    ("resourcetype", "string", false),
];

/// The operators, with the operands each takes.
pub(crate) const OPERATORS: &[(&str, &str)] = &[
    ("eq", "<D:operand-property/><D:operand-literal/>"),
    ("lt", "<D:operand-property/><D:operand-literal/>"),
    ("gt", "<D:operand-property/><D:operand-literal/>"),
    ("lte", "<D:operand-property/><D:operand-literal/>"),
    ("gte", "<D:operand-property/><D:operand-literal/>"),
    ("like", "<D:operand-property/><D:operand-literal/>"),
    ("is-defined", "<D:operand-property/>"),
    ("is-collection", ""),
    ("contains", "<D:operand-literal/>"),
    ("and", ""),
    ("or", ""),
    ("not", ""),
];

/// `DAV:supported-query-grammar-set`'s content.
pub(crate) const GRAMMARS: &str = "<D:supported-query-grammar><D:grammar><D:basicsearch/></D:grammar></D:supported-query-grammar>";

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct S(HashMap<Name, String>, bool, &'static str);

    impl Subject for S {
        fn prop(&self, name: &Name) -> Option<String> {
            self.0.get(name).cloned()
        }
        fn is_collection(&self) -> bool {
            self.1
        }
        fn contains(&self, text: &str) -> bool {
            self.2.to_lowercase().contains(&text.to_lowercase())
        }
    }

    const Q: &str = r#"<?xml version="1.0"?>
<D:searchrequest xmlns:D="DAV:" xmlns:Z="urn:z">
 <D:basicsearch>
  <D:select><D:prop><D:getcontentlength/><Z:tag/></D:prop></D:select>
  <D:from><D:scope><D:href>/docs/</D:href><D:depth>infinity</D:depth></D:scope></D:from>
  <D:where>
   <D:and>
    <D:gt><D:prop><D:getcontentlength/></D:prop><D:literal>10</D:literal></D:gt>
    <D:or>
     <D:like caseless="yes"><D:prop><D:displayname/></D:prop><D:literal>%report_</D:literal></D:like>
     <D:contains>needle</D:contains>
    </D:or>
    <D:not><D:is-collection/></D:not>
   </D:and>
  </D:where>
  <D:orderby><D:order><D:prop><D:getcontentlength/></D:prop><D:descending/></D:order></D:orderby>
  <D:limit><D:nresults>5</D:nresults></D:limit>
 </D:basicsearch>
</D:searchrequest>"#;

    #[test]
    fn parses_and_evaluates() {
        let q = parse(&crate::xml::parse(Q.as_bytes()).unwrap()).unwrap();
        assert_eq!(
            q.scopes,
            vec![Scope {
                href: "/docs/".into(),
                depth: None
            }]
        );
        assert_eq!(q.limit, Some(5));
        assert!(q.order[0].descending);
        let cond = q.cond.unwrap();
        let mk = |len: &str, name: &str, dir: bool, body: &'static str| {
            let mut m = HashMap::new();
            m.insert(Name::new(DAV, "getcontentlength"), len.to_owned());
            m.insert(Name::new(DAV, "displayname"), name.to_owned());
            S(m, dir, body)
        };
        assert!(cond.eval(&mk("11", "Annual REPORT1", false, "")));
        assert!(!cond.eval(&mk("9", "annual report1", false, "")));
        assert!(!cond.eval(&mk("11", "annual report", false, "")));
        assert!(cond.eval(&mk("11", "x", false, "has a NEEDLE in it")));
        assert!(!cond.eval(&mk("11", "report1", true, "")));
    }

    #[test]
    fn refuses_bad_queries() {
        for q in [
            "<D:searchrequest xmlns:D='DAV:'/>",
            "<D:searchrequest xmlns:D='DAV:'><D:basicsearch><D:select><D:allprop/></D:select></D:basicsearch></D:searchrequest>",
            "<D:searchrequest xmlns:D='DAV:'><D:basicsearch><D:select><D:allprop/></D:select><D:from><D:scope><D:href>/</D:href></D:scope></D:from><D:where><D:eq><D:prop><D:a/></D:prop></D:eq></D:where></D:basicsearch></D:searchrequest>",
            "<D:searchrequest xmlns:D='DAV:'><D:basicsearch><D:select><D:allprop/></D:select><D:from><D:scope><D:href>/</D:href></D:scope></D:from><D:where><D:bogus/></D:where></D:basicsearch></D:searchrequest>",
        ] {
            assert!(
                parse(&crate::xml::parse(q.as_bytes()).unwrap()).is_none(),
                "{q}"
            );
        }
    }

    #[test]
    fn likes() {
        assert!(like("abc", "abc", false));
        assert!(like("abc", "a%", false));
        assert!(like("abc", "%c", false));
        assert!(like("abc", "a_c", false));
        assert!(like("abc", "%", false));
        assert!(!like("abc", "a_", false));
        assert!(like("a%c", "a\\%c", false));
        assert!(!like("abc", "a\\%c", false));
        assert!(like("ABC", "a%", true));
        assert!(like("aXbXc", "%b%c", false));
        assert!(like("中文名", "中%", false));
        assert!(like("", "%", false));
        assert!(like("", "", false));
        assert!(!like("a", "", false));
        assert!(like("abc", "%%%c", false));
        // The pattern bound makes a long adversarial pattern cheap to reject.
        let value = "a".repeat(100_000);
        let pattern = format!("%{}b", "a".repeat(254));
        assert!(!like(&value, &pattern, false));
    }

    #[test]
    fn compares() {
        let n = Name::new(DAV, "getcontentlength");
        assert_eq!(compare(&n, "9", "10", false), Ordering::Less);
        let d = Name::new(DAV, "getlastmodified");
        assert_eq!(
            compare(
                &d,
                "Tue, 01 Dec 2026 10:00:00 GMT",
                "2026-12-01T09:00:00Z",
                false
            ),
            Ordering::Greater
        );
        assert_eq!(date_secs("1970-01-02T00:00:00Z"), Some(86400));
        let t = Name::new("urn:z", "t");
        assert_eq!(compare(&t, "B", "a", true), Ordering::Greater);
        assert_eq!(compare(&t, "B", "a", false), Ordering::Less);
    }
}
