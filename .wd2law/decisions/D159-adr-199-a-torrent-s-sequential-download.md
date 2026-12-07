---
id: D159
title: 'ADR-199: A torrent''s sequential download, and the bytes of each file it has'
status: accepted
owner: lesismal
refs:
    - docs/adr/199-bittorrent-sequential.md
    - ADR-196
created_at: "2026-11-29T23:38:31+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:30+08:00"
updated_by: lesismal
---

## Context

fit's client downloads a torrent's pieces in order when asked (fib's Torrent.SetSequential, kept in torrents.json) and its Admin API lists each file's bytes had (fib's File.BytesCompleted). ADR-196 gave akio-bittorrent a Reader that asks for the pieces it reads first, and file priorities (akit's A287), but the picker took every other piece rarest first, and a caller could read only how many pieces a torrent had (TorrentStats::pieces_have), not which.

## Decision

- Torrent::set_sequential(bool), Torrent::is_sequential() and AddOptions::sequential. The picker keeps its ranks (pieces a reader waits for, then a reader's readahead, then high, then normal files' pieces); in a sequential download it takes the pieces of the top rank in order, pieces in progress in order too, where it took them rarest first. Web seeds take the first free piece of the top rank as well. A choking peer's allowed-fast pieces (BEP 6) are still taken while choked, whatever their place: they cost nothing and the peer gives no others. Turning it on or off asks every peer for blocks…

## Consequences

- akit's Admin API takes sequential on an add and a PATCH instead of refusing it 501, and its files list gives every file's completed. - In order, a torrent with many peers spreads its pieces less across the swarm: the choice is the caller's, as in fib. - No new cost when off: one bool read per pick. file_progress walks each file's pieces under the torrent's lock, once per call.
