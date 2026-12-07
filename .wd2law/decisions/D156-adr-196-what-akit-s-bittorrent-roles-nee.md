---
id: D156
title: 'ADR-196: What akit''s BitTorrent roles need of akio-bittorrent'
status: accepted
owner: lesismal
refs:
    - docs/adr/196-bittorrent-for-akit.md
created_at: "2026-11-29T16:50:35+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:30+08:00"
updated_by: lesismal
---

## Context

akit runs BitTorrent roles (a client, a tracker, streaming of a torrent's files, an admin API and pages) that fit runs on fib's client and tracker. Its requests A283–A288 list what akio-bittorrent lacks for them: the client on the caller's engine, peers refused by address and connections bounded, limits changed at run time, the tracker store's bounds, a magnet link's own directory, a reader of a torrent's bytes, file priorities, the trackers' and web seeds' state and a recheck. Each part below is one request, landed as its own change.
