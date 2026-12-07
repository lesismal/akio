---
id: D033
title: 'ADR-033: BitTorrent fast resume'
status: accepted
owner: lesismal
refs:
    - docs/adr/033-bittorrent-fast-resume.md
    - ADR-018
created_at: "2026-11-18T12:56:10+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:24+08:00"
updated_by: lesismal
---

## Context

ADR-018 left one item of the akio-bittorrent client undone: fast-resume files. A torrent added again, after a restart or a crash, hash-checked all of its data before it did anything else: for a large torrent minutes of disk reads and SHA-1/SHA-256 work, and for a v2 torrent from a magnet link a fresh round of hash requests, because the piece layers fetched from peers were only held in memory. Peers, totals and limits were lost as well.

## Decision

1. **Format**: a bencoded dictionary, file = akio-bittorrent resume, version = 1, closed by checksum, the SHA-256 of the canonical encoding of the dictionary without that key. It holds the key info hash (and the v2 hash), the name, the info dictionary as raw bytes (so a magnet link restarts without metadata exchange), the have-bitfield, the v2 piece layers (root to concatenated hashes: the merkle state worth keeping; trees are rebuilt from them, and per-block hashes are not kept, as pieces are checked whole), one [size, mtime ns] per file ([] for a missing or padding file), clean and paused…

## Consequences

- A restarted client seeds or continues at once; a crash costs at most the pieces of the last save interval. Tests (tests/resume.rs, v1, v2 and hybrid each): restart after close with no peer at all and pieces_checked == 0; a child process SIGKILLed mid-download, restarted, finishing with no piece hashed again; a changed file (one byte, same size) checked again alone, its bad piece the only one downloaded again; truncated, flipped, empty and foreign resume files refused with a full check; export and import of paused state, limits and web seeds; a v2 magnet's fetched piece layers restored from…
