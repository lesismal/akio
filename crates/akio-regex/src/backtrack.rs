//! The bounded backtracker: the same answers as the capturing Pike VM ([`crate::pike`]) for
//! texts short enough, found faster (ADR-115, M15-T10).
//!
//! It walks [`Prog::caps`] depth first, the preferred branch of each split first, so the first
//! `Match` it reaches is the leftmost-first match from that start; starts are tried left to
//! right. Each (instruction, position) pair is visited at most once over the whole search: a pair
//! seen before led to no match then and leads to none now (whether a match follows does not
//! depend on the slots), so the work stays linear in the text times the program size, as Go's
//! `backtrack.go` and the `regex` crate's bounded backtracker do. The visited set is one bit per
//! pair, which bounds the texts it takes: [`fits`].

use std::cell::Cell;

use crate::{
    exec::{Inst, Prog, look_ok},
    pike::{NONE, cat_at, cat_before},
};

/// The most bits the visited set may have (32 KiB, as Go's `maxBacktrackVector`).
const MAX_VISITED_BITS: usize = 256 * 1024;

/// Whether a search of `text` from `start` fits the visited set.
pub(crate) fn fits(prog: &Prog, text: &str, start: usize) -> bool {
    let positions = text.len().saturating_sub(start).saturating_add(1);
    prog.caps.len().saturating_mul(positions) <= MAX_VISITED_BITS
}

/// A step of the walk: an instruction to try at a position, or a slot to put back once the
/// branch that set it has failed.
#[derive(Clone, Copy, Debug)]
enum Job {
    Explore(u32, usize),
    Restore(u32, usize),
}

/// The backtracker's working memory, kept per thread between searches.
#[derive(Debug, Default)]
struct Scratch {
    /// One bit per (position, instruction), position-major from the search's start; all clear
    /// between searches (each clears the part it used).
    visited: Vec<u64>,
    jobs: Vec<Job>,
}

thread_local! {
    /// One [`Scratch`] per thread, taken by a search and put back after.
    static SCRATCH: Cell<Option<Box<Scratch>>> = const { Cell::new(None) };
}

/// The leftmost-first match in `text` starting at `start` or later, as
/// [`pike::search`](crate::pike::search) finds it; the caller checks [`fits`] first. `out` holds
/// `2 * groups` slots and is overwritten.
pub(crate) fn search(prog: &Prog, text: &str, start: usize, out: &mut [usize]) -> bool {
    let mut sc = SCRATCH
        .try_with(Cell::take)
        .ok()
        .flatten()
        .unwrap_or_default();
    let found = run(prog, text, start, out, &mut sc);
    let _ = SCRATCH.try_with(|c| c.set(Some(sc)));
    found
}

fn run(prog: &Prog, text: &str, start: usize, out: &mut [usize], sc: &mut Scratch) -> bool {
    let insts = &prog.caps[..];
    let n = insts.len();
    let words = n
        .saturating_mul(text.len().saturating_sub(start).saturating_add(1))
        .div_ceil(64);
    if sc.visited.len() < words {
        sc.visited.resize(words, 0);
    }
    // The highest position visited: the visited set is clear past it.
    let mut hi = start;
    let mut found = false;
    let mut at = start;
    let mut steps = 0u64;
    loop {
        out.fill(NONE);
        if walk(prog, insts, text, start, at, out, sc, &mut hi, &mut steps) {
            found = true;
            break;
        }
        if prog.anchored() || at >= text.len() {
            break;
        }
        at += text[at..].chars().next().map_or(1, char::len_utf8);
    }
    let used = (hi - start + 1).saturating_mul(n).div_ceil(64);
    if let Some(v) = sc.visited.get_mut(..used) {
        v.fill(0);
    }
    crate::add_work(steps);
    found
}

/// The walk from instruction 0 at position `from`.
#[allow(clippy::too_many_arguments)]
fn walk(
    prog: &Prog,
    insts: &[Inst],
    text: &str,
    start: usize,
    from: usize,
    out: &mut [usize],
    sc: &mut Scratch,
    hi: &mut usize,
    steps: &mut u64,
) -> bool {
    if prog.anchored() && from != 0 {
        return false;
    }
    let n = insts.len();
    let Scratch { visited, jobs } = sc;
    jobs.clear();
    jobs.push(Job::Explore(0, from));
    while let Some(job) = jobs.pop() {
        let (mut pc, mut at) = match job {
            Job::Restore(slot, old) => {
                if let Some(s) = out.get_mut(slot as usize) {
                    *s = old;
                }
                continue;
            }
            Job::Explore(pc, at) => (pc, at),
        };
        loop {
            let bit = (at - start) * n + pc as usize;
            let Some(w) = visited.get_mut(bit / 64) else {
                break;
            };
            let mask = 1u64 << (bit % 64);
            if *w & mask != 0 {
                break;
            }
            *w |= mask;
            *steps = steps.saturating_add(1);
            if at > *hi {
                *hi = at;
            }
            let Some(&inst) = insts.get(pc as usize) else {
                break;
            };
            match inst {
                Inst::Split(a, b) => {
                    jobs.push(Job::Explore(b, at));
                    pc = a;
                }
                Inst::Jmp(x) => pc = x,
                Inst::Save(slot) => {
                    if let Some(s) = out.get_mut(slot as usize) {
                        jobs.push(Job::Restore(slot, *s));
                        *s = at;
                    }
                    pc += 1;
                }
                Inst::Look(l) => {
                    if !look_ok(l, cat_before(prog, text, at), cat_at(prog, text, at)) {
                        break;
                    }
                    pc += 1;
                }
                Inst::Match => return true,
                _ => match text.get(at..).and_then(|s| s.chars().next()) {
                    Some(c) if prog.consumes(inst, c) => {
                        at += c.len_utf8();
                        pc += 1;
                    }
                    _ => break,
                },
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use crate::{Regex, RegexBuilder, pike};

    /// Both engines on `re` and `text` from every start: the same match and the same groups.
    fn same(re: &Regex, text: &str) {
        let n = re.captures_len() * 2;
        for start in (0..=text.len()).filter(|&i| text.is_char_boundary(i)) {
            let (mut a, mut b) = (vec![0; n], vec![0; n]);
            assert!(super::fits(&re.prog, text, start));
            let fa = super::search(&re.prog, text, start, &mut a);
            let fb = pike::search(&re.prog, text, start, &mut b);
            assert_eq!(fa, fb, "{:?} on {text:?} from {start}", re.as_str());
            if fa {
                assert_eq!(a, b, "{:?} on {text:?} from {start}", re.as_str());
            }
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "exhaustive regex matrix: too slow under Miri")]
    fn agrees_with_the_pike_vm() {
        let patterns = [
            r"a+",
            r"(a)(b)?",
            r"(a*)*",
            r"(a*)+",
            r"(a|ab)(c|bcd)(d*)",
            r"(a+?)(a*)",
            r"(?:(a)|b)*",
            r"(a|b)*?c",
            r"^/old/(?P<id>[0-9]+)(/.*)?$",
            r"(\w+)\s*=\s*(\w*)",
            r"\b(\w)(\w*)\b",
            r"(?m)^(\w+)$",
            r"(?i)(é+)(x)?",
            r"(a{2,3})(a{0,2}?)",
            r"((a)|(b)|(c))+",
            r"(|a)+",
            r"(a|)+b",
            r"(.)(.)\B",
            r"\A(x*)\z",
        ];
        let texts = [
            "",
            "a",
            "ab",
            "abcd",
            "aaaa",
            "b",
            "baaac",
            "xa",
            "abcbcd",
            "/old/42/edit",
            "k = v, x=",
            "one two",
            "l1\nl2\n",
            "ÉéX",
            "aaaaaab",
            "cabbac",
            "xx",
            "x y",
        ];
        for p in patterns {
            let re = Regex::new(p).unwrap();
            for t in texts {
                same(&re, t);
            }
        }
        let re = RegexBuilder::new(r"(\d+)-(\w+)")
            .whole_text(true)
            .build()
            .unwrap();
        same(&re, "12-ab");
        same(&re, "12-ab ");
    }

    /// Small patterns from a few pieces, every subject over `ab` up to 5 characters.
    #[test]
    fn agrees_on_generated_patterns() {
        let atoms = [
            "a", "b", "(a)", "(b|)", "(a|ab)", "(a*)", "(b+?)", "[ab]", r"\b", "(?:a|b)",
        ];
        let ops = ["", "*", "+", "?", "*?", "{1,2}"];
        let mut seed = 0x2545_f491_u32;
        let mut next = |m: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed as usize % m
        };
        let mut texts = vec![String::new()];
        let max_len = if cfg!(miri) { 3 } else { 5 };
        for len in 1..=max_len {
            for k in 0..1usize << len {
                texts.push(
                    (0..len)
                        .map(|i| if k >> i & 1 == 1 { 'b' } else { 'a' })
                        .collect(),
                );
            }
        }
        let count = if cfg!(miri) { 5 } else { 400 };
        for _ in 0..count {
            let mut p = String::new();
            for _ in 0..=next(4) {
                p.push_str(atoms[next(atoms.len())]);
                p.push_str(ops[next(ops.len())]);
            }
            if next(4) == 0 {
                p = format!("({p})|{}", atoms[next(atoms.len())]);
            }
            let Ok(re) = Regex::new(&p) else { continue };
            for t in &texts {
                same(&re, t);
            }
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "64 KiB input: too slow under Miri")]
    fn long_texts_go_to_the_pike_vm() {
        let re = Regex::new(r"(a+)(b)").unwrap();
        let n = 64 * 1024;
        let long = "a".repeat(n) + "b";
        assert!(!super::fits(&re.prog, &long, 0));
        let c = re.captures(&long).unwrap();
        assert_eq!(c.get(1), Some(0..n));
        assert_eq!(c.get(2), Some(n..long.len()));
    }
}
