// Go's syntax that akio-regex reads and the `regex` crate does not, or reads otherwise (akit
// A326, ADR-200), written the `regex` crate's way, so `regex_search` and `regex_match` can
// compare the engines on patterns that use it (included by both with `#[path]`):
//
// * `\Q...\E`: each character escaped;
// * octal escapes (`\0`, `\12`, `\101`): `\x{...}`;
// * `\p{Name}`, `\pN`, `\P{...}`, `\p{^...}`: `\p{gc=Name}` when `Name` is a general category,
//   else `\p{sc=Name}` (Go's script is the Script property; the `regex` crate's bare `\p{Greek}`
//   is Script_Extensions), else as written (`Any`, `ASCII`, `Assigned`).
//
// A pattern akio-regex refuses may come out as anything: only what it compiles is compared.

/// Whether the `regex` crate reads `pattern` as akio-regex does, once rewritten. Not when it has
/// `--`: in a class, akio-regex (as Go) reads `[!--x]` as the range `!`-`-` and `x`, where the
/// `regex` crate reads a set difference (ADR-200).
pub fn comparable(pattern: &str) -> bool {
    !pattern.contains("--")
}

fn octal(c: Option<char>) -> Option<u32> {
    c.and_then(|c| c.to_digit(8))
}

/// The `regex` crate's spelling of the Unicode class named `name`.
fn class(name: &str, negate: bool) -> String {
    let p = if negate { 'P' } else { 'p' };
    for key in ["gc", "sc"] {
        let s = format!("\\{p}{{{key}={name}}}");
        if regex::Regex::new(&s).is_ok() {
            return s;
        }
    }
    format!("\\{p}{{{name}}}")
}

pub fn to_regex_crate(pattern: &str) -> String {
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = String::with_capacity(pattern.len());
    let mut i = 0;
    // In a class, and whether at its start (where `]` is itself).
    let mut in_class = false;
    let mut class_start = false;
    while i < chars.len() {
        let c = chars[i];
        i += 1;
        if c == '[' {
            if in_class && chars.get(i) == Some(&':') {
                // `[:alpha:]`, copied up to its `:]`.
                out.push('[');
                while i < chars.len() {
                    out.push(chars[i]);
                    i += 1;
                    if chars[i - 1] == ']' && chars.get(i.wrapping_sub(2)) == Some(&':') {
                        break;
                    }
                }
                class_start = false;
                continue;
            }
            out.push('[');
            if !in_class {
                in_class = true;
                class_start = true;
                if chars.get(i) == Some(&'^') {
                    out.push('^');
                    i += 1;
                }
            }
            continue;
        }
        if c == ']' && in_class && !class_start {
            in_class = false;
            out.push(']');
            continue;
        }
        class_start = false;
        if c != '\\' {
            out.push(c);
            continue;
        }
        let Some(&e) = chars.get(i) else {
            out.push('\\');
            break;
        };
        i += 1;
        match e {
            'Q' if !in_class => {
                while i < chars.len() {
                    if chars[i] == '\\' && chars.get(i + 1) == Some(&'E') {
                        i += 2;
                        break;
                    }
                    let mut b = [0; 4];
                    out.push_str(&regex::escape(chars[i].encode_utf8(&mut b)));
                    i += 1;
                }
            }
            '0'..='7' if e == '0' || octal(chars.get(i).copied()).is_some() => {
                let mut v = e as u32 - '0' as u32;
                for _ in 0..2 {
                    let Some(d) = octal(chars.get(i).copied()) else {
                        break;
                    };
                    v = v * 8 + d;
                    i += 1;
                }
                out.push_str(&format!("\\x{{{v:x}}}"));
            }
            'p' | 'P' => {
                let mut negate = e == 'P';
                let name: String = if chars.get(i) == Some(&'{') {
                    let Some(end) = chars[i..].iter().position(|&c| c == '}') else {
                        out.push('\\');
                        out.push(e);
                        continue;
                    };
                    let n = chars[i + 1..i + end].iter().collect();
                    i += end + 1;
                    n
                } else {
                    let Some(&n) = chars.get(i) else {
                        out.push('\\');
                        out.push(e);
                        continue;
                    };
                    i += 1;
                    n.to_string()
                };
                let name = match name.strip_prefix('^') {
                    Some(n) => {
                        negate = !negate;
                        n.to_owned()
                    }
                    None => name,
                };
                out.push_str(&class(&name, negate));
            }
            _ => {
                out.push('\\');
                out.push(e);
            }
        }
    }
    out
}
