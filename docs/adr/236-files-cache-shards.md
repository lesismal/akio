# ADR-236: The static file cache in shards, with a doorkeeper once full

English | [简体中文](236-files-cache-shards.zh-CN.md)

Status: accepted (2026-12-03). akio-http's `Files`; follow-up of fit's I229 (fit `8424dba0`).

## Context

fit's static handler kept its lookups under one lock. A set of files far larger than the cache,
asked for at random, missed on nearly every request, and every miss took that lock for writing
to keep a path it would not be asked for again. The lock was held about 1 µs and waited for
261 µs on average; fit's workers reading it waited too. fit split the lookups in shards with a
doorkeeper (I229) and went from 113k to 220k QPS on 2.1 M random 8 KiB files.

akio-http's `Files` had the same shape, and worse:

- The map was in 16 shards, but every fill and every eviction took one `Mutex<Rings>` for the
  whole cache, holding the open-file ring and the memory ring.
- Under that lock, `Rings::remove` found a path by a linear search of both rings, and a fill
  did it once for the path and once per entry evicted. At the default 64 MiB and 8 KiB files
  the memory ring holds about 8,000 entries: three linear searches of thousands of paths per
  miss, while every other disk-pool thread waited.
- Every miss was kept, pushing out an entry that might be asked for again.
- A hit on the I/O thread took a shard's read lock and waited for it when a fill held it
  (rule 1: no lock another thread may hold for long).

## Decision

- **Shards own their bounds.** Each shard (cache-line aligned) holds its paths' entries, the
  ones holding bytes in a CLOCK ring of its own, and evicts within its share of
  `max_cache_bytes`. A map slot records its place in the ring, so removal is O(1) (swap-remove,
  then the moved slot's index is fixed through the map). Only entries holding an open file stay
  in one ring for the whole cache (`max_open`, 64 by default, a short linear search), under a
  lock taken only to fill or evict such entries and always before a shard's lock.
- **How many shards.** Twice the disk pool's threads (16), from 16 to 256, so 32 by default;
  but no more than leaves each shard room for eight of the largest entries
  (`max_cached_bytes`, at least 4 KiB), so a file the cache may keep fits a share. A power of
  two; a small bound gets one shard and keeps the old semantics. A file (with its twins and
  copies) larger than a shard's share is served and not kept.
- **A seeded hash.** The shard comes from bits 40 and up of a `RandomState` hash of the path
  (it was an unseeded FNV-1a), so a client cannot aim its paths at one shard.
- **A doorkeeper once full.** A shard is full when keeping one more entry pushed another out,
  or its bytes are within a sixteenth of its share; the open ring when it holds `max_open`.
  Then a path not kept before is kept only when the doorkeeper saw it lately: two bits of a
  lock-free bitmap (eight bits per entry the cache may keep, cleared once a quarter are set, so
  at most one false positive in sixteen). A path not admitted is read for its request and takes
  no write lock. A path kept already is replaced when it changes, full or not.
- **The I/O thread never waits.** `fresh` and `tried_fresh` take their read locks with
  `try_read`; when a fill holds one, the request goes to the disk pool, as a miss.
- **Forgetting a path never kept** (a `404`) takes only a read lock.

As in fit, the shard count follows the threads that fill the cache, not the CPUs; nothing per
request was added on the hit path beyond the seeded hash replacing FNV-1a.

## Consequences

- Tests: `shards_leave_room_for_the_largest_files`,
  `doorkeeper_admits_a_path_seen_before_and_few_others`,
  `a_full_shard_keeps_a_path_the_second_time`, `a_hit_does_not_wait_for_a_shard_held_by_a_fill`,
  `shards_hold_their_bounds_under_concurrent_fills` (eight threads filling, hitting and
  forgetting over 400 files in eight shards). `check_ring` checks every shard's ring against its
  map, each entry in its own shard, and the open ring against the open entries.
- The bound is shared: a skewed set whose hot files hash to one shard evicts within that
  shard's share while others have room. With 32 shards of 2 MiB that costs little; fit accepted
  the same.
- A file read once from a full cache is read again in full on its next miss, as before, and
  kept then.
- akit's static handler uses `Files`; it gets this when it moves to the akio commit.

## Measured (2026-12-04)

The 2026-12-04 benchmark is in `bench/results/files-cache-shards-2026-12-04`. It ran as fit's I229
did:

- gpu51, 8 epoll event loops (`examples/files-bench.rs`) with `Files` at its defaults (32 shards).
- 2.1 M random 8 KiB files on a tmpfs.
- `wrk`, three alternating rounds, against the commit before (`788dd4de`) and nginx with
  `open_file_cache`.

Results:

- **Random files, 512 connections:** 2,076 to 248,357 QPS (119.7x), 74.8% of nginx. 256
  connections give 118.7x.
- **akit's defaults** (8 shards of 8 MiB): 121.0x.
- **The hot file:** unchanged (−0.2%), 1.27x nginx.
- **CPU per request at rand-512:** from 520 µs to 31.9 µs (nginx 23.9 µs).
- **Latency at rand-512:** p50 from 244 ms to 1.78 ms, p99 from 323 ms to 6.74 ms (nginx 1.95 ms).

The old build kept one CPU busy, 88% of it comparing `Path`s in the linear ring search under the
one lock. The new build spends about 0.3% on locks; what is left against nginx is the open, stat,
read and close of every miss.

The shard locks' waits were not timed directly; akio has no lock statistics.

On io_uring, in a separate run the same day:

- Random files at 512 connections: 2,065 to 249,689 QPS (120.9x), 75.4% of nginx.
- The hot file: unchanged, 1.37x nginx.
- Random files are level with epoll; the bound is the disk pool's syscalls on both backends.
