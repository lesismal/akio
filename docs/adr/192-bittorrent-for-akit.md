# ADR-192: What akit's BitTorrent roles need of akio-bittorrent

English | [简体中文](192-bittorrent-for-akit.zh-CN.md)

Status: accepted (2026-11-29; akit A283–A288)

## Context

akit runs BitTorrent roles (a client, a tracker, streaming of a torrent's files, an admin API and
pages) that fit runs on fib's client and tracker. Its requests A283–A288 list what
akio-bittorrent lacks for them: the client on the caller's engine, peers refused by address and
connections bounded, limits changed at run time, the tracker store's bounds, a magnet link's own
directory, a reader of a torrent's bytes, file priorities, the trackers' and web seeds' state and a
recheck. Each part below is one request, landed as its own change.

## A284: a peer filter, connections and dials bounded, limits changed in place

### Decision

- `ClientConfig::filter: Option<PeerFilter>` (`Arc<dyn Fn(&SocketAddr) -> bool>`, `true` allows),
  replaced by `Client::set_filter` and asked again by `Client::refilter`. A refused peer is closed
  as its TCP connection opens (before the handshake), its incoming uTP connection is ignored
  (`on_accept` returns `None`, so no answer goes out), it is never dialed nor remembered from a
  tracker, PEX, LSD or the DHT, and its DHT queries get no answer. `refilter` closes the connected
  peers the filter now refuses and forgets the refused addresses. The filter is called with the
  canonical address (IPv4-mapped as IPv4); one that panics refuses.
- `ClientConfig::max_conns` (200), `max_half_open` (32), `disk_queue_bytes` (64 MiB), fib's
  defaults. A shared `Gate` holds the bounds (atomics) and three counters, each kept by a guard
  whose `Drop` gives the place back, so no path can leak one:
  - a handshaken peer holds a `ConnSlot` (in `Peer`), given back when the torrent drops it;
  - a dial holds a `DialSlot` from `connect_more` (reserved by a compare-and-swap within both
    `max_half_open` and `max_conns - conns`) to the end of its handshake or its failure (the TCP
    dial's acceptor or the session holds it);
  - a downloaded piece holds `DiskBytes` from `verify_and_write` until its job has run.
  An incoming connection past `max_conns` is closed as it opens; `add_peer` refuses one past it.
- `disk_queue_bytes`: past it no block is requested of peers nor web seeds (`fill_requests` and
  `web_seed_work` return), and a torrent asks again as its pieces are written (and at the next
  tick for the others). fib holds the peers' reads instead; akio's peers are TCP connections and
  uTP streams, and uTP has no read hold, while not asking bounds the bytes as well: at most the
  bound plus the blocks already asked for (a pipeline of 64 blocks a peer).
- `Limits` (`max_conns`, `max_half_open`, `max_peers_per_torrent`, `upload_slots`,
  `disk_queue_bytes`, `rate_limits`) with `Client::limits`/`set_limits`, and `TorrentLimits`
  (`max_peers`, `upload_slots`: `None` follows the client; `rate_limits`) with
  `Torrent::limits`/`set_limits`. Changes keep the peers: past a lowered bound the peers that moved
  the fewest bytes go (each torrent to its own bound, then across the client to `max_conns`), the
  upload slots are chosen again at once and dials start for a raised bound.
- `Client::connections`, `half_open`, `disk_queued` report the counters.

### Consequences

- A client with more than 200 connections in all (four torrents of 50) now stops at 200 unless
  `max_conns` is raised: fib's default, and what akit asks for.
- Tests: `tests/limits.rs` (never dialed until allowed, an incoming refused peer closed,
  `refilter`, the bounds raised and lowered in place, the disk queue bounded behind a storage
  that holds its writes).
