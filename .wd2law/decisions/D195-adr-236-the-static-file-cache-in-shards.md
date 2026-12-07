---
id: D195
title: 'ADR-236: The static file cache in shards, with a doorkeeper once full'
status: accepted
owner: lesismal
refs:
    - docs/adr/236-files-cache-shards.md
created_at: "2026-12-03T17:54:08+08:00"
created_by: lesismal
updated_at: "2026-12-07T12:14:32+08:00"
updated_by: lesismal
---

## Context

fit's static handler kept its lookups under one lock. A set of files far larger than the cache, asked for at random, missed on nearly every request, and every miss took that lock for writing to keep a path it would not be asked for again. The lock was held about 1 µs and waited for 261 µs on average; fit's workers reading it waited too. fit split the lookups in shards with a doorkeeper (I229) and went from 113k to 220k QPS on 2.1 M random 8 KiB files.

## Decision

- **Shards own their bounds.** Each shard (cache-line aligned) holds its paths' entries, the ones holding bytes in a CLOCK ring of its own, and evicts within its share of max_cache_bytes. A map slot records its place in the ring, so removal is O(1) (swap-remove, then the moved slot's index is fixed through the map). Only entries holding an open file stay in one ring for the whole cache (max_open, 64 by default, a short linear search), under a lock taken only to fill or evict such entries and always before a shard's lock. - **How many shards.** Twice the disk pool's threads (16), from 16 to…

## Consequences

- Tests: shards_leave_room_for_the_largest_files, doorkeeper_admits_a_path_seen_before_and_few_others, a_full_shard_keeps_a_path_the_second_time, a_hit_does_not_wait_for_a_shard_held_by_a_fill, shards_hold_their_bounds_under_concurrent_fills (eight threads filling, hitting and forgetting over 400 files in eight shards). check_ring checks every shard's ring against its map, each entry in its own shard, and the open ring against the open entries. - The bound is shared: a skewed set whose hot files hash to one shard evicts within that shard's share while others have room. With 32 shards of 2 MiB…
