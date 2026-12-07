---
id: D064
title: 'ADR-066: Change notifications for the static file cache (inotify / kqueue)'
status: accepted
owner: lesismal
refs:
    - docs/adr/066-static-files-change-notifications.md
created_at: "2026-11-20T12:00:00+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:25+08:00"
updated_by: lesismal
---

## Context

akio_http::files::Files caches small files in memory and keeps an open handle for large ones. An entry is trusted for check_interval (default 5 s); after that the disk pool runs stat again on the file and its .br / .zst / .gz twins. That has two costs. A change can take up to one interval to show. Every hot file is stated again every interval, and because only a fresh hit is answered on the I/O thread, one request per interval detours through the disk pool. The DEV-PLAN listed "inotify-based change tracking" as not done.

## Decision

### 1. akio-sys: FsWatcher

## Consequences

- With watch on, a change shows as soon as its notification arrives (milliseconds in the tests). Unchanged hot files are no longer stated, nor detoured through the disk pool, every interval. - Cost with watch off: a cache hit (fresh, 50 M lookups, best of 5) took 96.1–96.9 ns on this branch and 98.7–99.1 ns on main b22519ae. The runs alternated 5 times each in one quiet.sh session on gpu51 (Ryzen 7 7800X3D, core 2), so there is no regression. - The public API only grows: Files::watch, Files::max_watches; FsWatcher, FsEvent and WatchId in akio-sys. - Tests: - akio-sys: writes, creation, atomic…
