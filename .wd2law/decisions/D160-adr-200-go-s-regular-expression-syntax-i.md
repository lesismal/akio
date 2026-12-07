---
id: D160
title: 'ADR-200: Go''s regular expression syntax in akio-regex'
status: accepted
owner: lesismal
refs:
    - docs/adr/200-regex-go-syntax.md
created_at: "2026-11-29T12:00:00+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:30+08:00"
updated_by: lesismal
---

## Context

akit compiles fit's patterns with akio-regex: route rewrites, redirects, log and LLM filters, and since I159 the re: patterns of its BitTorrent RSS rules. fit runs Go's regexp, and its users write Go's syntax. akio-regex read a subset of the regex crate's syntax, so a fit config with a Unicode class (\p{Han} for CJK titles), a POSIX class ([[:alpha:]]), \Q...\E or an octal escape was refused when akit loaded it. akit asked for that syntax, matching as Go matches it.

## Decision

akio-regex's parser reads, as Go 1.27's regexp/syntax does:

## Consequences

- akit's config loader stops refusing these patterns (its I159 RSS rules, and every other place it compiles a fit pattern), after it moves its akio pin. - The regex_search and regex_match fuzz targets rewrite this syntax the regex crate's way before comparing (fuzz/fuzz_targets/regex_go.rs): \Q...\E escaped, octal as \x{...}, a class as \p{gc=...} or \p{sc=...}. The router's comparison with its old engine counts the old engine's refusals of class escapes and POSIX classes as the documented superset. - Still refused where Go reads them: a lone [ in a class, and [\d-z] (Go reads the -…
