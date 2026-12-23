---
created_at: "2026-12-23T09:40:00+08:00"
created_by: lesismal
actor: human
branch: main
commit: 199da4216
sessions:
    - S20261208-031329
    - S20261222-044450
    - S20261222-174609
    - S20261222-215301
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

## S20261222-215301 [open] HttpArena 复测：gpu51 上 HTTPArena 更到官方最新，akio main 最新提交，与 aegon/viltrum/ntex/dusty/actix/fib 跑完整测试，出含 CPU/MEM 的报告
- by lesismal (agent:dsh) [main], since 12-22 21:53, tasks 
- last: HttpArena 3轮完整压测(27/27 rc=0, 零错) + akio三模式43项/resilience全部完成，gpu51服务与sysctl已恢复；报告已生成至 bench/results/httparena-2026-12-22/report.md。总分: akio-uring 14567(#1), akio-evloop 14325(#2), aegon 14318(#3), akio-steal 14081(#4), viltrum 13595(#5)。Resilience: steal 34/37, evloop 34/37, uring 33/37(OOM: slow-read/window-stall/ws-fragment-bomb, uring另OOM ws-deflate-bomb)

Next todo: M15-T07 Benchmark: Crypto on aarch64
