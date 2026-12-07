---
id: D111
title: 'ADR-115: Where an akio-regex pattern matches, its groups, and Go''s templates'
status: accepted
owner: lesismal
refs:
    - docs/adr/115-regex-matches-groups-expand.md
    - ADR-047
    - ADR-051
created_at: "2026-11-24T20:20:32+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:27+08:00"
updated_by: lesismal
---

## Context

akit, the gateway built on akio, follows fit, which runs Go's regexp. fit's rewrite middleware replaces each match of a regular expression in the request's path (regexp, replacement with $1 and ${name}), and its redirect middleware builds the URL from the groups of the one match ("to": "/new/$1"). akio-regex (ADR-047, ADR-051) answered only whether a pattern occurs in a text: it parsed groups but captured nothing, and laziness and (?U) were accepted and ignored. akit refused the fields as not supported yet (akit's request A32).

## Decision

1. **Matches and groups on Regex**: find and find_at(text, start) (a byte range), find_iter, captures and captures_at (a Captures: each group's range by number with get, by name with name, the whole match with range), captures_len and group_names. find_at and captures_at take a start that is not a character boundary, or past the end, as no match; assertions see the text before the start (^ is still the start of the text). 2. **The leftmost-first semantics of Go's regexp** (the regex crate's too): the match that starts first, and among those the one the pattern prefers. The parser now keeps…

## Consequences

- akit's rewrite (regexp, replacement) and redirect (groups in to) run as fit's, compiled when the config is. - Regex::new on a pattern with groups repeated past 20 000 instructions in the capturing program now fails where it compiled before; a pattern with more than 1000 groups fails too. Both are far beyond what routes and log filters use. - Compiling builds one more program (about the size of the first plus two instructions per group); the DFA is built from the first as before. - A pattern that is a single group of literal text, (abc), still takes the literal fast path for is_match and…
