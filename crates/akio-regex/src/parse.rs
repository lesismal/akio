//! Pattern syntax to a tree ([`Node`]), with the flags applied: case folding is done here, so
//! the tree only has characters, classes, `.`, assertions, concatenation, alternation, counted
//! repetition (greedy or lazy, `(?U)` applied) and capturing groups.

use std::collections::HashMap;

use crate::{Error, tables};

/// Largest pattern, in bytes. Parsing is linear-ish in the pattern except for class
/// de-duplication, which is indexed; this bounds the memory a caller-supplied pattern can make
/// the parser allocate before the instruction/emit limits apply.
const MAX_PATTERN_LEN: usize = 32 * 1024;
/// Largest repetition count in `{m,n}`.
const MAX_REPEAT: u32 = 1000;
/// Deepest group nesting.
const MAX_DEPTH: u32 = 64;
/// Most capturing groups in a pattern.
const MAX_GROUPS: u32 = 1000;

/// A zero-width assertion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Look {
    /// `^`, `\A`: the start of the input.
    StartText,
    /// `$`, `\z`: the end of the input.
    EndText,
    /// `(?m)^`: the start of the input or after `\n`.
    StartLine,
    /// `(?m)$`: the end of the input or before `\n`.
    EndLine,
    /// `\b`: between a word character and something else (`\w`: Unicode, or ASCII with
    /// [`Options::ascii`]).
    Word,
    /// `\B`: not at a word boundary.
    NotWord,
}

pub(crate) enum Node {
    Empty,
    Char(char),
    /// Index of a class (sorted, merged ranges) in [`Parsed::classes`].
    Class(u32),
    /// `.`: any character but `\n`, or any at all with `nl`.
    Any {
        nl: bool,
    },
    Look(Look),
    Concat(Vec<Node>),
    Alt(Vec<Node>),
    /// `x{min,max}`, greedy or lazy (`(?U)` already applied).
    Repeat {
        node: Box<Node>,
        min: u32,
        max: Option<u32>,
        greedy: bool,
    },
    /// A capturing group: its number (1 for the first `(` of the pattern) and what is inside.
    Group(u32, Box<Node>),
}

/// The parse result: the tree and the classes it refers to.
pub(crate) struct Parsed {
    pub(crate) root: Node,
    /// The options it was parsed with (the compiler applies [`Options::whole`]).
    pub(crate) opts: Options,
    pub(crate) classes: Vec<Box<[(u32, u32)]>>,
    /// The name of each group, by number (group 0, the whole match, has none).
    pub(crate) names: Vec<Option<Box<str>>>,
}

/// Compile options that change what the syntax means.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct Options {
    /// `\d \w \s` (and negations) are ASCII; `\b \B` see ASCII word characters.
    pub(crate) ascii: bool,
    /// The pattern matches the whole text only (`\A(?:...)\z`).
    pub(crate) whole: bool,
}

pub(crate) fn parse(pattern: &str, opts: Options) -> Result<Parsed, Error> {
    if pattern.len() > MAX_PATTERN_LEN {
        return Err(Error {
            pos: MAX_PATTERN_LEN,
            msg: "pattern too large",
        });
    }
    let mut p = Parser {
        ascii: opts.ascii,
        chars: pattern.char_indices().collect(),
        len: pattern.len(),
        i: 0,
        depth: 0,
        flags: Flags::default(),
        names: Vec::new(),
        groups: vec![None],
        classes: Vec::new(),
        class_index: HashMap::new(),
    };
    let root = p.alt()?;
    if p.peek().is_some() {
        return p.err("unmatched `)`");
    }
    Ok(Parsed {
        root,
        opts,
        classes: p.classes,
        names: p.groups,
    })
}

#[derive(Clone, Copy, Default)]
struct Flags {
    /// `i`: case-insensitive.
    i: bool,
    /// `m`: `^` and `$` match at line boundaries.
    m: bool,
    /// `s`: `.` matches `\n`.
    s: bool,
    /// `U`: greedy and lazy repetition swapped.
    u: bool,
}

/// Whether `c` is in the sorted ranges `r`.
pub(crate) fn in_ranges(r: &[(u32, u32)], c: u32) -> bool {
    let i = r.partition_point(|&(_, hi)| hi < c);
    r.get(i).is_some_and(|&(lo, _)| lo <= c)
}

/// Sorts and merges ranges; with `negate`, complements them over all code points.
fn normalize(mut r: Vec<(u32, u32)>, negate: bool) -> Vec<(u32, u32)> {
    r.sort_unstable();
    let mut out: Vec<(u32, u32)> = Vec::with_capacity(r.len());
    for (lo, hi) in r {
        match out.last_mut() {
            Some(last) if lo <= last.1.saturating_add(1) => last.1 = last.1.max(hi),
            _ => out.push((lo, hi)),
        }
    }
    if !negate {
        return out;
    }
    let mut neg = Vec::with_capacity(out.len() + 1);
    let mut next = 0u32;
    for (lo, hi) in out {
        if lo > next {
            neg.push((next, lo - 1));
        }
        next = hi + 1;
    }
    if next <= 0x10_ffff {
        neg.push((next, 0x10_ffff));
    }
    neg
}

/// The next case variant of `c` (`c` itself when it has none).
fn fold_next(c: u32) -> u32 {
    match tables::FOLD.binary_search_by_key(&c, |&(k, _)| k) {
        Ok(i) => tables::FOLD[i].1,
        Err(_) => c,
    }
}

/// Adds the case variants of every character in `r` (simple case folding).
fn fold(r: &mut Vec<(u32, u32)>) {
    for k in 0..r.len() {
        let (lo, hi) = r[k];
        let start = tables::FOLD.partition_point(|&(c, _)| c < lo);
        for &(c, mut x) in tables::FOLD[start..].iter().take_while(|&&(c, _)| c <= hi) {
            while x != c {
                r.push((x, x));
                x = fold_next(x);
            }
        }
    }
}

/// ASCII `\d`, `\w` and `\s` (`[0-9]`, `[0-9A-Za-z_]`, `[\t\n\x0B\x0C\r ]`).
const ASCII_DIGIT: &[(u32, u32)] = &[(0x30, 0x39)];
const ASCII_WORD: &[(u32, u32)] = &[(0x30, 0x39), (0x41, 0x5a), (0x5f, 0x5f), (0x61, 0x7a)];
const ASCII_SPACE: &[(u32, u32)] = &[(0x09, 0x0d), (0x20, 0x20)];

/// A Perl class (`\d \w \s` and negations): its ranges and whether it is negated.
fn perl_class(c: char, ascii: bool) -> Option<(&'static [(u32, u32)], bool)> {
    let (digit, word, space) = if ascii {
        (ASCII_DIGIT, ASCII_WORD, ASCII_SPACE)
    } else {
        (tables::DIGIT, tables::WORD, tables::SPACE)
    };
    Some(match c {
        'd' => (digit, false),
        'D' => (digit, true),
        'w' => (word, false),
        'W' => (word, true),
        's' => (space, false),
        'S' => (space, true),
        _ => return None,
    })
}

/// ASCII ranges of a POSIX class (`[[:alpha:]]`), as Go's `regexp/syntax` has them.
#[cold]
#[inline(never)]
fn posix_class(name: &str) -> Option<&'static [(u32, u32)]> {
    Some(match name {
        "alnum" => &[(0x30, 0x39), (0x41, 0x5a), (0x61, 0x7a)],
        "alpha" => &[(0x41, 0x5a), (0x61, 0x7a)],
        "ascii" => &[(0x00, 0x7f)],
        "blank" => &[(0x09, 0x09), (0x20, 0x20)],
        "cntrl" => &[(0x00, 0x1f), (0x7f, 0x7f)],
        "digit" => ASCII_DIGIT,
        "graph" => &[(0x21, 0x7e)],
        "lower" => &[(0x61, 0x7a)],
        "print" => &[(0x20, 0x7e)],
        "punct" => &[(0x21, 0x2f), (0x3a, 0x40), (0x5b, 0x60), (0x7b, 0x7e)],
        "space" => ASCII_SPACE,
        "upper" => &[(0x41, 0x5a)],
        "word" => ASCII_WORD,
        "xdigit" => &[(0x30, 0x39), (0x41, 0x46), (0x61, 0x66)],
        _ => return None,
    })
}

/// A Unicode class name as Go's `regexp/syntax` compares them: `_`, `-` and spaces dropped, the
/// first letter upper case and the rest lower case (`upper case-letter` is `Uppercaseletter`).
#[cold]
#[inline(never)]
fn canonical_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars().filter(|&c| !matches!(c, '_' | '-' | ' ')) {
        if out.is_empty() {
            out.push(c.to_ascii_uppercase());
        } else {
            out.push(c.to_ascii_lowercase());
        }
    }
    out
}

/// What a general category name stands for: the two-letter categories it is made of.
const CATEGORY_NAMES: &[(&str, &[&str])] = &[
    ("C", &["Cc", "Cf", "Cn", "Co", "Cs"]),
    ("L", &["Ll", "Lm", "Lo", "Lt", "Lu"]),
    ("LC", &["Ll", "Lt", "Lu"]),
    ("M", &["Mc", "Me", "Mn"]),
    ("N", &["Nd", "Nl", "No"]),
    ("P", &["Pc", "Pd", "Pe", "Pf", "Pi", "Po", "Ps"]),
    ("S", &["Sc", "Sk", "Sm", "So"]),
    ("Z", &["Zl", "Zp", "Zs"]),
    // Unicode's long names (Go's `unicode.CategoryAliases`).
    ("Cased_Letter", &["Ll", "Lt", "Lu"]),
    ("Close_Punctuation", &["Pe"]),
    ("Combining_Mark", &["Mc", "Me", "Mn"]),
    ("Connector_Punctuation", &["Pc"]),
    ("Control", &["Cc"]),
    ("Currency_Symbol", &["Sc"]),
    ("Dash_Punctuation", &["Pd"]),
    ("Decimal_Number", &["Nd"]),
    ("Enclosing_Mark", &["Me"]),
    ("Final_Punctuation", &["Pf"]),
    ("Format", &["Cf"]),
    ("Initial_Punctuation", &["Pi"]),
    ("Letter", &["Ll", "Lm", "Lo", "Lt", "Lu"]),
    ("Letter_Number", &["Nl"]),
    ("Line_Separator", &["Zl"]),
    ("Lowercase_Letter", &["Ll"]),
    ("Mark", &["Mc", "Me", "Mn"]),
    ("Math_Symbol", &["Sm"]),
    ("Modifier_Letter", &["Lm"]),
    ("Modifier_Symbol", &["Sk"]),
    ("Nonspacing_Mark", &["Mn"]),
    ("Number", &["Nd", "Nl", "No"]),
    ("Open_Punctuation", &["Ps"]),
    ("Other", &["Cc", "Cf", "Cn", "Co", "Cs"]),
    ("Other_Letter", &["Lo"]),
    ("Other_Number", &["No"]),
    ("Other_Punctuation", &["Po"]),
    ("Other_Symbol", &["So"]),
    ("Paragraph_Separator", &["Zp"]),
    ("Private_Use", &["Co"]),
    ("Punctuation", &["Pc", "Pd", "Pe", "Pf", "Pi", "Po", "Ps"]),
    ("Separator", &["Zl", "Zp", "Zs"]),
    ("Space_Separator", &["Zs"]),
    ("Spacing_Mark", &["Mc"]),
    ("Surrogate", &["Cs"]),
    ("Symbol", &["Sc", "Sk", "Sm", "So"]),
    ("Titlecase_Letter", &["Lt"]),
    ("Unassigned", &["Cn"]),
    ("Uppercase_Letter", &["Lu"]),
    ("cntrl", &["Cc"]),
    ("digit", &["Nd"]),
    ("punct", &["Pc", "Pd", "Pe", "Pf", "Pi", "Po", "Ps"]),
];

/// The ranges a Unicode class name (`\p{name}`) stands for, as Go's `regexp/syntax` resolves
/// it: `Any`, `Assigned`, `ASCII`, a general category (`Lu`, `L`, `Letter`) or a script (`Han`,
/// the Script property), compared by [`canonical_name`]. Not sorted or merged.
#[cold]
#[inline(never)]
fn unicode_class(name: &str) -> Option<Vec<(u32, u32)>> {
    let want = canonical_name(name);
    let gc = |leaves: &[&str]| -> Vec<(u32, u32)> {
        let mut r = Vec::new();
        for leaf in leaves {
            if let Some((_, t)) = tables::CATEGORIES.iter().find(|(n, _)| n == leaf) {
                r.extend_from_slice(t);
            }
        }
        r
    };
    match want.as_str() {
        "Any" => return Some(vec![(0, 0x10_ffff)]),
        "Assigned" => return Some(normalize(gc(&["Cn"]), true)),
        "Ascii" => return Some(vec![(0, 0x7f)]),
        _ => {}
    }
    if let Some((_, t)) = tables::CATEGORIES
        .iter()
        .find(|(n, _)| canonical_name(n) == want)
    {
        return Some(t.to_vec());
    }
    if let Some((_, leaves)) = CATEGORY_NAMES
        .iter()
        .find(|(n, _)| canonical_name(n) == want)
    {
        return Some(gc(leaves));
    }
    tables::SCRIPTS
        .iter()
        .find(|(n, _)| canonical_name(n) == want)
        .map(|(_, t)| t.to_vec())
}

/// What an escape stands for.
enum Escape {
    Char(char),
    /// A class: sorted, merged ranges, negation and case folding applied.
    Class(Vec<(u32, u32)>),
    Look(Look),
}

/// What an atom turned out to be.
enum Atom {
    Node(Node),
    /// A `(?flags)` group: it changes the flags and matches nothing.
    Flags,
    /// `\Q...\E`: literals, one node each (a repetition after it applies to the last one).
    Literals(Vec<Node>),
}

struct Parser {
    /// [`Options::ascii`].
    ascii: bool,
    chars: Vec<(usize, char)>,
    len: usize,
    i: usize,
    depth: u32,
    flags: Flags,
    /// Group names seen (duplicates are an error, as in the `regex` crate).
    names: Vec<String>,
    /// The name of each capturing group so far, by number (`None` for group 0 and unnamed ones).
    groups: Vec<Option<Box<str>>>,
    classes: Vec<Box<[(u32, u32)]>>,
    /// The same classes as `classes`, indexed by their ranges, for constant-time interning.
    class_index: HashMap<Box<[(u32, u32)]>, u32>,
}

impl Parser {
    fn pos(&self) -> usize {
        self.chars.get(self.i).map_or(self.len, |&(p, _)| p)
    }

    fn err<T>(&self, msg: &'static str) -> Result<T, Error> {
        Err(Error {
            pos: self.pos(),
            msg,
        })
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.i).map(|&(_, c)| c)
    }

    fn peek2(&self) -> Option<char> {
        self.chars.get(self.i + 1).map(|&(_, c)| c)
    }

    fn eat(&mut self, c: char) -> bool {
        if self.peek() == Some(c) {
            self.i += 1;
            true
        } else {
            false
        }
    }

    /// Interns a class (sorted, merged ranges) and returns its node.
    fn class_node(&mut self, r: Vec<(u32, u32)>) -> Node {
        let r = r.into_boxed_slice();
        if let Some(&i) = self.class_index.get(&r) {
            return Node::Class(i);
        }
        let i = self.classes.len() as u32;
        self.classes.push(r.clone());
        self.class_index.insert(r, i);
        Node::Class(i)
    }

    /// A literal, case-folded under `(?i)`.
    fn literal(&mut self, c: char) -> Node {
        if self.flags.i && fold_next(c as u32) != c as u32 {
            let mut r = vec![(c as u32, c as u32)];
            fold(&mut r);
            let r = normalize(r, false);
            return self.class_node(r);
        }
        Node::Char(c)
    }

    fn alt(&mut self) -> Result<Node, Error> {
        let mut alts = vec![self.concat()?];
        while self.eat('|') {
            alts.push(self.concat()?);
        }
        Ok(if alts.len() == 1 {
            alts.pop().unwrap_or(Node::Empty)
        } else {
            Node::Alt(alts)
        })
    }

    fn concat(&mut self) -> Result<Node, Error> {
        let mut items = Vec::new();
        while let Some(c) = self.peek() {
            if c == '|' || c == ')' {
                break;
            }
            match self.atom()? {
                Atom::Node(n) => items.push(self.quantifiers(n)?),
                Atom::Literals(mut lits) => {
                    if let Some(last) = lits.pop() {
                        items.extend(lits);
                        items.push(self.quantifiers(last)?);
                    }
                }
                // A quantifier right after it reaches `atom` and is refused there.
                Atom::Flags => {}
            }
        }
        Ok(match items.len() {
            0 => Node::Empty,
            1 => items.pop().unwrap_or(Node::Empty),
            _ => Node::Concat(items),
        })
    }

    fn atom(&mut self) -> Result<Atom, Error> {
        let Some(c) = self.peek() else {
            return self.err("unexpected end of pattern");
        };
        if matches!(c, '*' | '+' | '?' | '{') {
            return self.err("repetition operator missing expression");
        }
        self.i += 1;
        Ok(Atom::Node(match c {
            '.' => Node::Any { nl: self.flags.s },
            '^' => Node::Look(if self.flags.m {
                Look::StartLine
            } else {
                Look::StartText
            }),
            '$' => Node::Look(if self.flags.m {
                Look::EndLine
            } else {
                Look::EndText
            }),
            '(' => return self.group(),
            '[' => self.class()?,
            '\\' if self.eat('Q') => return Ok(self.quoted()),
            '\\' => match self.escape(false)? {
                Escape::Char(c) => self.literal(c),
                Escape::Class(r) => self.class_node(r),
                Escape::Look(l) => Node::Look(l),
            },
            c => self.literal(c),
        }))
    }

    /// Flags after `(?` up to (not including) `:` or `)`.
    fn flags(&mut self) -> Result<Flags, Error> {
        let mut f = self.flags;
        let mut seen: Vec<char> = Vec::new();
        let mut negated = false;
        let mut dangling = false;
        loop {
            let Some(c) = self.peek() else {
                return self.err("unclosed group");
            };
            if c == ':' || c == ')' {
                break;
            }
            if c == '-' {
                if negated {
                    return self.err("repeated negation in flags");
                }
                negated = true;
                dangling = true;
                self.i += 1;
                continue;
            }
            if seen.contains(&c) {
                return self.err("duplicate flag");
            }
            seen.push(c);
            dangling = false;
            match c {
                'i' => f.i = !negated,
                'm' => f.m = !negated,
                's' => f.s = !negated,
                // Swapped greediness.
                'U' => f.u = !negated,
                'u' | 'x' | 'R' => {
                    return self.err("unsupported flag (only i, m, s and U are supported)");
                }
                _ => return self.err("unrecognized flag"),
            }
            self.i += 1;
        }
        if dangling {
            return self.err("expected a flag after `-`");
        }
        if seen.is_empty() && !negated && self.peek() == Some(')') {
            return self.err("repetition operator missing expression");
        }
        Ok(f)
    }

    fn group_name(&mut self) -> Result<String, Error> {
        let start = self.i;
        while let Some(c) = self.peek() {
            if c == '>' {
                break;
            }
            let ok = if self.i == start {
                c == '_' || c.is_alphabetic()
            } else {
                c == '_' || c == '.' || c == '[' || c == ']' || c.is_alphanumeric()
            };
            if !ok {
                return self.err("invalid group name");
            }
            self.i += 1;
        }
        if self.i == start || self.peek() != Some('>') {
            return self.err("invalid group name");
        }
        let name: String = self.chars[start..self.i].iter().map(|&(_, c)| c).collect();
        if self.names.contains(&name) {
            return self.err("duplicate group name");
        }
        self.names.push(name.clone());
        self.i += 1;
        Ok(name)
    }

    /// After a `(`.
    fn group(&mut self) -> Result<Atom, Error> {
        if self.depth >= MAX_DEPTH {
            return self.err("groups nested too deeply");
        }
        let saved = self.flags;
        // The group's number, for a capturing group: taken at its `(`, before the groups inside.
        let mut capture = None;
        if self.eat('?') {
            if self.peek() == Some('<') && matches!(self.peek2(), Some('=' | '!')) {
                return self.err("look-around is not supported");
            }
            if self.eat('<') || (self.peek() == Some('P') && self.peek2() == Some('<')) {
                if self.peek() == Some('P') {
                    self.i += 2;
                }
                let name = self.group_name()?;
                capture = Some(self.new_group(Some(name.into()))?);
            } else {
                let f = self.flags()?;
                if self.eat(')') {
                    // `(?i)`: the flags hold until the end of the enclosing group.
                    self.flags = f;
                    return Ok(Atom::Flags);
                }
                self.i += 1; // `:`
                self.flags = f;
            }
        } else {
            capture = Some(self.new_group(None)?);
        }
        self.depth += 1;
        let inner = self.alt();
        self.depth -= 1;
        self.flags = saved;
        let inner = inner?;
        if !self.eat(')') {
            return self.err("unclosed group");
        }
        Ok(Atom::Node(match capture {
            Some(k) => Node::Group(k, Box::new(inner)),
            None => inner,
        }))
    }

    /// Numbers a new capturing group.
    fn new_group(&mut self, name: Option<Box<str>>) -> Result<u32, Error> {
        let Ok(k) = u32::try_from(self.groups.len()) else {
            return self.err("too many groups");
        };
        if k > MAX_GROUPS {
            return self.err("too many groups");
        }
        self.groups.push(name);
        Ok(k)
    }

    fn hex(&mut self, digits: usize) -> Result<char, Error> {
        let mut v = 0u32;
        if self.eat('{') {
            let start = self.i;
            while let Some(d) = self.peek().and_then(|c| c.to_digit(16)) {
                if self.i - start >= 8 {
                    return self.err("invalid escape: too many hex digits");
                }
                v = v * 16 + d;
                self.i += 1;
            }
            if self.i == start || !self.eat('}') {
                return self.err("invalid hex escape");
            }
        } else {
            for _ in 0..digits {
                let Some(d) = self.peek().and_then(|c| c.to_digit(16)) else {
                    return self.err("invalid hex escape");
                };
                v = v * 16 + d;
                self.i += 1;
            }
        }
        match char::from_u32(v) {
            Some(c) => Ok(c),
            None => self.err("invalid escape: not a Unicode scalar value"),
        }
    }

    /// After `\Q`: the characters up to `\E` or the end of the pattern, each a literal, as Go
    /// reads them (no escapes inside: `\Q\\E` is one `\`).
    #[cold]
    #[inline(never)]
    fn quoted(&mut self) -> Atom {
        let mut lits = Vec::new();
        while let Some(c) = self.peek() {
            self.i += 1;
            if c == '\\' && self.peek() == Some('E') {
                self.i += 1;
                break;
            }
            lits.push(self.literal(c));
        }
        Atom::Literals(lits)
    }

    /// After `\p` or `\P` (`negate`): `\pL`, `\p{Greek}`, `\p{^Greek}`. Folded under `(?i)`,
    /// then negated, as Go does.
    #[cold]
    #[inline(never)]
    fn unicode_escape(&mut self, mut negate: bool) -> Result<Vec<(u32, u32)>, Error> {
        let start = self.i;
        let name: String = if self.eat('{') {
            let from = self.i;
            while self.peek().is_some_and(|c| c != '}') {
                self.i += 1;
            }
            if !self.eat('}') {
                self.i = start;
                return self.err("unclosed Unicode class name");
            }
            self.chars[from..self.i - 1]
                .iter()
                .map(|&(_, c)| c)
                .collect()
        } else {
            let Some(c) = self.peek() else {
                return self.err("incomplete escape");
            };
            self.i += 1;
            c.to_string()
        };
        let mut name = name.as_str();
        if let Some(rest) = name.strip_prefix('^') {
            negate = !negate;
            name = rest;
        }
        let Some(mut r) = unicode_class(name) else {
            self.i = start;
            return self.err("unknown Unicode class");
        };
        if self.flags.i {
            r = normalize(r, false);
            fold(&mut r);
        }
        Ok(normalize(r, negate))
    }

    /// An octal escape after `\` and its first digit `d` (`0` to `7`), as Go reads them: `\0`,
    /// or two or three digits (`\12`, `\101`); a lone `\1` ... `\7` is a backreference.
    #[cold]
    #[inline(never)]
    fn octal(&mut self, d: u32) -> Result<char, Error> {
        let octal = |c: Option<char>| c.and_then(|c| c.to_digit(8));
        if d != 0 && octal(self.peek()).is_none() {
            self.i -= 1;
            return self.err("backreferences are not supported");
        }
        let mut v = d;
        for _ in 0..2 {
            let Some(x) = octal(self.peek()) else {
                break;
            };
            v = v * 8 + x;
            self.i += 1;
        }
        // At most 0o777.
        Ok(char::from_u32(v).unwrap_or('\0'))
    }

    /// After a `\`.
    fn escape(&mut self, in_class: bool) -> Result<Escape, Error> {
        let Some(c) = self.peek() else {
            return self.err("incomplete escape");
        };
        self.i += 1;
        if let Some((r, neg)) = perl_class(c, self.ascii) {
            return Ok(Escape::Class(normalize(r.to_vec(), neg)));
        }
        if c == 'p' || c == 'P' {
            return Ok(Escape::Class(self.unicode_escape(c == 'P')?));
        }
        if !in_class {
            let look = match c {
                'b' | 'B' if self.peek() == Some('{') => {
                    return self.err("special word boundaries (`\\b{...}`) are not supported");
                }
                'b' => Some(Look::Word),
                'B' => Some(Look::NotWord),
                'A' => Some(Look::StartText),
                'z' => Some(Look::EndText),
                _ => None,
            };
            if let Some(l) = look {
                return Ok(Escape::Look(l));
            }
        }
        Ok(Escape::Char(match c {
            'n' => '\n',
            't' => '\t',
            'r' => '\r',
            'f' => '\x0c',
            'v' => '\x0b',
            'a' => '\x07',
            'x' => self.hex(2)?,
            'u' => self.hex(4)?,
            'U' => self.hex(8)?,
            '0'..='7' => self.octal(c as u32 - '0' as u32)?,
            c if c.is_ascii() && !c.is_ascii_alphanumeric() && c != '<' && c != '>' => c,
            _ => {
                self.i -= 1;
                return self.err(if in_class {
                    "unsupported escape in class"
                } else {
                    "unsupported escape (backreferences and other assertions are not supported)"
                });
            }
        }))
    }

    /// After a `[`.
    fn class(&mut self) -> Result<Node, Error> {
        let negate = self.eat('^');
        let mut ranges: Vec<(u32, u32)> = Vec::new();
        let mut first = true;
        loop {
            let Some(c) = self.peek() else {
                return self.err("unclosed character class");
            };
            if c == ']' && !first {
                self.i += 1;
                break;
            }
            first = false;
            if c == '[' {
                if self.peek2() == Some(':') {
                    ranges.extend(self.posix()?);
                    continue;
                }
                return self.err("nested classes are not supported");
            }
            if matches!(
                (c, self.peek2()),
                ('&', Some('&')) | ('~', Some('~')) | ('-', Some('-'))
            ) {
                return self.err("class set operations are not supported");
            }
            self.i += 1;
            let lo = if c == '\\' {
                match self.escape(true)? {
                    Escape::Char(c) => c,
                    Escape::Class(r) => {
                        ranges.extend(r);
                        if self.peek() == Some('-') && !matches!(self.peek2(), Some(']') | None) {
                            return self.err("invalid range boundary: a class");
                        }
                        continue;
                    }
                    Escape::Look(_) => return self.err("unsupported escape in class"),
                }
            } else {
                c
            };
            if self.peek() == Some('-') && !matches!(self.peek2(), Some(']') | None) {
                self.i += 1;
                let hi = match self.peek() {
                    Some('\\') => {
                        self.i += 1;
                        match self.escape(true)? {
                            Escape::Char(c) => c,
                            Escape::Class(..) | Escape::Look(_) => {
                                return self.err("invalid range boundary: a class");
                            }
                        }
                    }
                    Some('[') => return self.err("invalid range boundary: a class"),
                    Some(c) => {
                        self.i += 1;
                        c
                    }
                    None => return self.err("unclosed character class"),
                };
                if lo > hi {
                    return self.err("invalid class range: start > end");
                }
                ranges.push((lo as u32, hi as u32));
            } else {
                ranges.push((lo as u32, lo as u32));
            }
        }
        // Case folding comes before negation: `(?i)[^x]` excludes `X` too.
        if self.flags.i {
            fold(&mut ranges);
        }
        let r = normalize(ranges, negate);
        Ok(self.class_node(r))
    }

    /// At `[:` in a class: `[:alpha:]` or `[:^alpha:]` (ASCII), folded under `(?i)`, then negated,
    /// as Go does.
    #[cold]
    #[inline(never)]
    fn posix(&mut self) -> Result<Vec<(u32, u32)>, Error> {
        let from = self.i + 2;
        let Some(end) = (from..self.chars.len().saturating_sub(1))
            .find(|&k| self.chars[k].1 == ':' && self.chars[k + 1].1 == ']')
        else {
            return self.err("nested classes are not supported");
        };
        let name: String = self.chars[from..end].iter().map(|&(_, c)| c).collect();
        let (negate, name) = match name.strip_prefix('^') {
            Some(n) => (true, n),
            None => (false, name.as_str()),
        };
        let Some(r) = posix_class(name) else {
            return self.err("unknown POSIX class");
        };
        self.i = end + 2;
        let mut r = r.to_vec();
        if self.flags.i {
            fold(&mut r);
        }
        Ok(normalize(r, negate))
    }

    fn skip_space(&mut self) {
        while self.peek().is_some_and(char::is_whitespace) {
            self.i += 1;
        }
    }

    /// A count in `{m,n}`, with whitespace around it; `None` (nothing consumed) without digits.
    fn number(&mut self) -> Result<Option<u32>, Error> {
        let before = self.i;
        self.skip_space();
        let start = self.i;
        let mut v = 0u32;
        while let Some(d) = self.peek().and_then(|c| c.to_digit(10)) {
            v = v.saturating_mul(10).saturating_add(d);
            self.i += 1;
        }
        if self.i == start {
            self.i = before;
            return Ok(None);
        }
        if v > MAX_REPEAT {
            return self.err("repetition count too large (at most 1000)");
        }
        self.skip_space();
        Ok(Some(v))
    }

    fn quantifiers(&mut self, mut node: Node) -> Result<Node, Error> {
        // Each quantifier wraps the node once more: a chain of them (`a{1}{1}{1}...`) nests
        // as deeply as groups do, and counts toward the same bound, so that compiling and
        // dropping the tree cannot overflow the stack.
        let mut chain = 0;
        loop {
            let (min, max) = match self.peek() {
                Some('*') => (0, None),
                Some('+') => (1, None),
                Some('?') => (0, Some(1)),
                Some('{') => {
                    self.i += 1;
                    let Some(min) = self.number()? else {
                        return self.err("repetition quantifier expects a decimal");
                    };
                    let max = if self.eat(',') {
                        self.number()?
                    } else {
                        Some(min)
                    };
                    if self.peek() != Some('}') {
                        return self.err("unclosed counted repetition");
                    }
                    if max.is_some_and(|m| m < min) {
                        return self.err("invalid repetition range: min > max");
                    }
                    (min, max)
                }
                _ => return Ok(node),
            };
            chain += 1;
            if self.depth + chain > MAX_DEPTH {
                return self.err("repetitions nested too deeply");
            }
            self.i += 1;
            // Lazy (`*?`) or, under `(?U)`, greedy: it changes where a match ends and what the
            // groups hold, not whether a text matches.
            let greedy = self.eat('?') == self.flags.u;
            node = Node::Repeat {
                node: Box::new(node),
                min,
                max,
                greedy,
            };
        }
    }
}
