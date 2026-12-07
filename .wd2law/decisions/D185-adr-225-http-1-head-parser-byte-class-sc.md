---
id: D185
title: 'ADR-225: HTTP/1 head parser: byte-class scans in akio-buf, SSE2/AVX2 on x86_64, one pass over names and the head text'
status: accepted
owner: lesismal
refs:
    - docs/adr/225-http1-head-scans.md
created_at: "2026-12-02T06:00:41+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:31+08:00"
updated_by: lesismal
---

## Context

akio_ws::http1 (the head parser behind akio-http's HTTP/1 server and client) took 1.05–1.12× of httparse's time on whole heads (gpu51, tools/codec-bench). It sits on the HTTP/1.1 hot path: h1-user-path measured akio at about 900 more user cycles per request than aegon on the baseline profile. A profile of the codec bench showed the field loop itself at about the same cost as httparse's (about 22% each). The extra time was elsewhere:

## Decision

1. **A new module akio_buf::scan** (#[doc(hidden)], for akio-ws) holds the byte-class scans: visible_end (a request target: 0x21..=0x7e), value_end (a field value: anything but a control byte other than HTAB, or DEL), find_lf, plus tchar_str and visible_str, which return a token or a target as &str, and text, which returns the head as &str when it is ASCII. Each result is exact: every path returns the same index. 2. **x86_64**: SSE2 (in the x86_64 baseline, so no detection) for the first two 16-byte blocks of a run, inline. Most runs (field values, targets) end there. A run still going after…

## Consequences

Same-run A/B on gpu51 (Ryzen 7 7800X3D) through quiet.sh, tools/codec-bench, three rounds of each build in alternation, CPU 2, ratio to httparse in the same process:
