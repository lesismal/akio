---
created_at: "2026-12-22T20:38:30+08:00"
created_by: lesismal
actor: agent:dsh
branch: main
commit: 7a9c25602
sessions:
    - S20261208-031329
    - S20261222-044450
    - S20261222-174609
    - S20261222-182236
---

## S20261208-031329 [paused] Get an external security review of akio-crypto, akio-tls, the HTTP/1 and HTTP/2 parsers
- by lesismal (agent:claude-code) [main], since 12-08 03:13, tasks M14-T01
- last: waiting: user engages an external reviewer (docs/security-review/engagement.md)
- next: user engages a reviewer per docs/security-review/engagement.md
- next: file report and close findings

## S20261222-044450 [open] Recursive variant search on the 140 newly confirmed medium+ findings (audit coverage)
- by lesismal (agent:dsh) [main], since 12-22 04:44, tasks M14-T10
- last: Audit continuation: root-caused the 16 bad-location gaps (gate.cjs repo index hits its 200k cap inside target/ so short path refs never resolve; all 16 cited files/lines exist under crates/) and the check-002 verdict gap (run-agents.cjs command-harness wrapper name prompt-${pid}-${Date.now()}.txt collides between parallel workers; check-002 slot got check-003 content in all 3 runs). Follow-up solo check of check-002 running (variants-recursive-check4); 4 recite subagents re-locating the 16 findings at HEAD; M14-T12/T13 created for the 25 confirmed recursive-variant findings (3 medium, 22 low).

## S20261222-174609 [open] Fix 3 confirmed medium-severity recursive-variant findings
- by lesismal (agent:dsh) [main], since 12-22 17:46, tasks M14-T12
- last: Audit report gaps CLOSED: (1) second-check gap — check-002 group re-run solo (run-agents.cjs wrapper-name collision root-caused), adjudicated 21 cross-run verdict disagreements against the variants-pending expansion precedent (CI mutable-tag/unpinned-tool findings stay confirmed; MAX_PIECES-capped bittorrent pair refuted), all 58 recursive findings now checked: 27 confirmed (7 medium, 20 low), 5 primitive, 26 refuted. (2) location gap — all 16 bad-location findings verified FIXED at HEAD by 4 recite subagents (remediation commits 6cc70e5e8/10f25b6c6/0c376c597/01ba7584f moved the code; refs lacked crates/ prefix); citations corrected + remediation notes added. Final report rebuilt: 526 findings, 13 primitives, 235 owner-facts, 100 refuted, location 522 ok/4 soft/0 bad, NO GAPS. M14-T12: 3 of 7 mediums fixed (WebDAV PROPPATCH ops cap + in-loop prop cap; protobuf JSON value-count budget; io_uring accept canonicalization), tests green, uring cross-checked for Linux.

## S20261222-182236 [open] Fix 22 confirmed low-severity recursive-variant findings
- by lesismal (agent:dsh) [main], since 12-22 18:22, tasks M14-T13
- last: Workspace gate after T12/T13: all binaries pass except akio-webrtc mdns ipv4_queries_are_placed_on_the_interface_they_arrived_on — verified pre-existing/environment-dependent (fails identically at 3b7b1289a; macOS VM-bridge interface interference; no akio-webrtc/sys code touched this session). Audit continuation complete: report clean (526 findings, no gaps), all 27 confirmed recursive-variant findings remediated.

Next todo: M15-T07 Benchmark: Crypto on aarch64
