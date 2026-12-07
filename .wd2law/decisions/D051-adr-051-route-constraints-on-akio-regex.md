---
id: D051
title: 'ADR-051: Route constraints on akio-regex'
status: accepted
owner: lesismal
refs:
    - docs/adr/051-router-on-akio-regex.md
    - ADR-007
    - ADR-047
created_at: "2026-11-19T12:00:00+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:24+08:00"
updated_by: lesismal
---

## Context

The workspace had two regex engines. akio_http::re (DEV-PLAN wave A, ADR-007) matched route constraints ({id:[0-9]+}): a Thompson NFA with a bit-parallel simulation for programs of at most 64 consuming instructions and a Pike VM above that, whole-segment matching, ASCII \d \w \s, no flags and no assertions but ^ $. akio-regex (ADR-047) is the engine behind akio-log's message filters: Unicode classes, (?i), \b, an unanchored search, and a DFA built at compile time. ADR-047 left moving the router onto akio-regex for later, because the two differ in anchoring and in what \d means, and either…

## Decision

1. **akio-regex gains RegexBuilder** with two options (Regex::new(p) is RegexBuilder::new(p).build(), unchanged): - whole_text(true): the pattern matches the whole text or nothing, as if written \A(?:pattern)\z. The compiler puts the two assertions around the program; a literal pattern compares with == instead of str::contains. - ascii_classes(true): \d \w \s and their negations are [0-9], [0-9A-Za-z_] and [\t\n\x0B\x0C\r ], and \b \B see ASCII word characters (non-ASCII characters are not word characters). Literals, classes, . and (?i) keep their Unicode meaning. - Regex equality now…

## Consequences

- Cost (gpu51, CPU 2, same-run A/B under quiet.sh, base = main before this change): examples/router-bench.rs, ns per lookup, medians of the 6 quiet rounds of 10 (in the other 4 the host slowed down 1.7× for both binaries alike, ratios unchanged): the GitHub table with {id:[0-9]+} / {number:[0-9]+} 28.1 → 28.1, a new table of 8 routes with varied constraints (counted repetition, alternation, classes, partial segments) 46.0 → 42.0, the plain and partial-segment tables 27.2 → 27.1 and 28.7 → 28.6; 0 allocations everywhere. The engine alone (tools/codec-bench regex): [0-9]+ on 7 digits 8.5 → 5.7…
