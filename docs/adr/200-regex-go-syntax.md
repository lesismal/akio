# ADR-200: Go's regular expression syntax in akio-regex

English | [简体中文](200-regex-go-syntax.zh-CN.md)

Status: accepted (2026-11-29). akit's A326.

## Context

akit compiles fit's patterns with akio-regex: route rewrites, redirects, log and LLM filters, and
since I159 the `re:` patterns of its BitTorrent RSS rules. fit runs Go's `regexp`, and its users
write Go's syntax. akio-regex read a subset of the `regex` crate's syntax, so a fit config with a
Unicode class (`\p{Han}` for CJK titles), a POSIX class (`[[:alpha:]]`), `\Q...\E` or an octal
escape was refused when akit loaded it. akit asked for that syntax, matching as Go matches it.

## Decision

akio-regex's parser reads, as Go 1.27's `regexp/syntax` does:

- **Unicode classes**: `\pL` (a one-letter name), `\p{Name}`, their negations `\PL`, `\P{Name}`,
  and `\p{^Name}` (`\P{^Name}` is `\p{Name}`), in or out of brackets. A name is `Any`,
  `Assigned`, `ASCII`, a general category (`Lu`, the one-letter unions `L` ... `Z`, `LC`, and
  Unicode's long names `Uppercase_Letter`, `Letter`, with Go's `cntrl`, `digit`, `punct`) or a
  script (`Han`, `Greek`, `Old_Italic`). Names are compared as Go compares them: `_`, `-` and
  spaces dropped, case ignored (`\p{upper case-letter}` is `\p{Lu}`). An unknown name is refused.
  A script is the Script property, as in Go: the `regex` crate's bare `\p{Greek}` reads
  Script_Extensions, which also holds shared punctuation such as `、`. Under `(?i)` a class is
  case-folded, then negated, as in Go (`(?i)\P{Lu}` matches neither `A` nor `a`).
- **POSIX classes** inside brackets: Go's fourteen (`alnum`, `alpha`, `ascii`, `blank`, `cntrl`,
  `digit`, `graph`, `lower`, `print`, `punct`, `space`, `upper`, `word`, `xdigit`) and their
  negations `[[:^alpha:]]`, ASCII. Folded then negated under `(?i)`, as in Go
  (`(?i)[[:^lower:]]` leaves out `A`-`Z`, `ſ` and the Kelvin sign too). An unknown name is
  refused; a `[` in a class that does not start one is still refused (Go reads it as itself, the
  `regex` crate as a nested class).
- **`\Q...\E`**: the text up to `\E`, or the end of the pattern, taken literally, with no escapes
  inside (`\Q\\E` is one `\`); a repetition after it applies to its last character
  (`\Qab\E+` is `ab+`), and one after an empty `\Q\E` is refused. Not in brackets.
- **Octal escapes**: `\0`, and two or three octal digits (`\12`, `\101`, up to `\777`), in or out
  of brackets; a lone `\1` ... `\7` is a backreference and still refused.

The Unicode data is the tables akio-regex already generates from regex-syntax 0.8.11
(`tools/regex-tables`), Unicode 16.0, now with the 30 two-letter general categories and the 170
scripts: about 5,000 ranges, 40 KB of read-only data. The one-letter categories and the long names
are unions built when a pattern is compiled. Go 1.27 has Unicode 17.0: a script added in 17.0
(`Sidetic`, say) is refused here, and a character it added is not in its class.

Only the parser changes. A class becomes the same sorted ranges a bracket class does, so the NFA,
the DFA, the Pike VM and their costs are untouched, and patterns that compiled before compile to
the same program. The error message for an unsupported escape no longer lists Unicode classes.

## Consequences

- akit's config loader stops refusing these patterns (its I159 RSS rules, and every other place it
  compiles a fit pattern), after it moves its akio pin.
- The `regex_search` and `regex_match` fuzz targets rewrite this syntax the `regex` crate's way
  before comparing (`fuzz/fuzz_targets/regex_go.rs`): `\Q...\E` escaped, octal as `\x{...}`, a
  class as `\p{gc=...}` or `\p{sc=...}`. The router's comparison with its old engine counts the
  old engine's refusals of class escapes and POSIX classes as the documented superset.
- Still refused where Go reads them: a lone `[` in a class, and `[\d-z]` (Go reads the `-`
  literally; the `regex` crate refuses it).
- Where Go and the `regex` crate differ, akio-regex reads as Go, as before: `[!--x]` is the range
  `!`-`-` and `x`, where the `regex` crate reads `--` as a set difference. The fuzz targets found
  it once octal escapes made such a range easy to write (`[\0--x]`) and now skip patterns with
  `--`.

## Verification

`crates/akio-regex/tests/go_syntax.rs`: 116 patterns (Go's `parse_test.go` cases for this syntax
and more), on 41 subjects each or on their own, with every match position printed by Go 1.27's
`regexp` (`FindAllStringIndex`, `tools/regex-tables/go-syntax`), with and without
`ascii_classes`, through `find_iter`, `is_match` and `is_match_fmt`; Go's refusals; Go's name
matching. The `regex_search` and `regex_match` fuzz targets ran with the new syntax in their
dictionary (4 workers, 5 minutes each, twice), the second time clean.

`codec-bench regex` and `logregex` A/B against `main` on gpu51 (BENCHMARKS "Go's regular
expression syntax in akio-regex"): the route and log-filter patterns compile to the same programs
as before. A first build ran one log pattern 8% slower and the 5 ns route cases 4–9% slower, with
the matcher's code unchanged and the same size: where its hot loops fell in the binary. Built with
loops aligned to 64 bytes, both sides were equal (0.990–1.008); the new parse functions are
`#[cold]` and `#[inline(never)]`, and as landed every case is at 0.925–1.023× of `main`.
